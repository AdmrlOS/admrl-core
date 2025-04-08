package hcrypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	ci "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	pb "github.com/libp2p/go-libp2p/core/sec/insecure/pb"
	"github.com/libp2p/go-msgio"
	"google.golang.org/protobuf/proto"

	// Import X-Wing KEM from Cloudflare
	"github.com/cloudflare/circl/kem/xwing"
)

// Logger is a minimal logging interface that can be implemented by various logging libraries
type Logger interface {
    Debug(msg string, keysAndValues ...interface{})
    Info(msg string, keysAndValues ...interface{})
    Warn(msg string, keysAndValues ...interface{})
    Error(msg string, keysAndValues ...interface{})
}

// standardLogger implements Logger using the standard log package
type standardLogger struct{}

func (l *standardLogger) Debug(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Info(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Warn(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

func (l *standardLogger) Error(msg string, keysAndValues ...interface{}) {
    args := formatLogArgs(msg, keysAndValues...)
    log.Print(args)
}

// formatLogArgs formats structured key-value pairs into a simple string for standard logger
func formatLogArgs(msg string, keysAndValues ...interface{}) string {
    if len(keysAndValues) == 0 {
        return msg
    }

    var builder bytes.Buffer
    builder.WriteString(msg)

    for i := 0; i < len(keysAndValues); i += 2 {
        if i+1 < len(keysAndValues) {
            builder.WriteString(fmt.Sprintf(" %v=%v", keysAndValues[i], keysAndValues[i+1]))
        } else {
            builder.WriteString(fmt.Sprintf(" %v=<missing value>", keysAndValues[i]))
        }
    }

    return builder.String()
}

// Transport implements sec.SecureTransport.
type Transport struct {
    id     peer.ID
    key    ci.PrivKey
    logger Logger
}

// TransportOpt is a function that configures a Transport
type TransportOpt func(*Transport)

// WithLogger sets a custom logger for the transport
func WithLogger(logger Logger) TransportOpt {
    return func(t *Transport) {
        if logger != nil {
            t.logger = logger
        }
    }
}

// New creates a new Transport with the given private key and optional configuration.
func New(privKey ci.PrivKey, opts ...TransportOpt) *Transport {
    id, err := peer.IDFromPrivateKey(privKey)
    if err != nil {
        panic(err)
    }

    // Default to standard logger
    t := &Transport{
        id:     id,
        key:    privKey,
        logger: &standardLogger{},
    }

    // Apply options
    for _, opt := range opts {
        opt(t)
    }

    t.logger.Info("Transport created", "id", id.String())
    return t
}

// bufferConn wraps a Conn, adding simple buffering with limits.
type bufferConn struct {
    *Conn
    readBuf  bytes.Buffer
    writeBuf bytes.Buffer
    readMu   sync.Mutex
    writeMu  sync.Mutex
}

func newBufferConn(c *Conn) *bufferConn {
    return &bufferConn{
        Conn: c,
    }
}

func (bc *bufferConn) Read(b []byte) (n int, err error) {
    bc.readMu.Lock()
    defer bc.readMu.Unlock()
    if bc.readBuf.Len() > 0 {
        return bc.readBuf.Read(b)
    }
    // Read a chunk from the underlying connection.
    tmp := make([]byte, 1<<16)
    n, err = bc.Conn.Read(tmp)
    if err != nil {
        return 0, err
    }
    data := tmp[:n]
    // Save any excess data in the buffer (with a limit).
    if len(data) > len(b) {
        extra := data[len(b):]
        if bc.readBuf.Len()+len(extra) > maxBufferedBytes {
            return 0, errors.New("buffer overflow: too much unread data")
        }
        bc.readBuf.Write(extra)
        data = data[:len(b)]
    }
    return copy(b, data), nil
}

func (bc *bufferConn) Write(b []byte) (n int, err error) {
    bc.writeMu.Lock()
    defer bc.writeMu.Unlock()
    return bc.Conn.Write(b)
}

// SecureInbound creates a secure connection from an inbound net.Conn.
func (t *Transport) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
    // Propagate context deadlines.
    if deadline, ok := ctx.Deadline(); ok {
        insecure.SetDeadline(deadline)
        defer insecure.SetDeadline(time.Time{})
    }

    conn := &Conn{
        Conn:        insecure,
        local:       t.id,
        localPubKey: t.key.GetPublic(),
        // Inbound connections are servers.
        isClient: false,
        logger:   t.logger,
    }

    t.logger.Debug("Running handshake for inbound connection")
    if err := conn.runHandshakeSync(ctx); err != nil {
        insecure.Close()
        t.logger.Error("Handshake failed", "error", err)
        return nil, fmt.Errorf("handshake inbound failed: %w", err)
    }

    if p != "" && p != conn.remote {
        insecure.Close()
        t.logger.Error("Remote peer ID mismatch", "expected", p, "received", conn.remote)
        return nil, fmt.Errorf("remote peer sent unexpected peer ID. expected=%s received=%s", p, conn.remote)
    }

    t.logger.Debug("Inbound connection secured", "remotePeer", conn.remote)
    return newBufferConn(conn), nil
}

// SecureOutbound creates a secure connection from an outbound net.Conn.
func (t *Transport) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
    if deadline, ok := ctx.Deadline(); ok {
        insecure.SetDeadline(deadline)
        defer insecure.SetDeadline(time.Time{})
    }

    conn := &Conn{
        Conn:        insecure,
        local:       t.id,
        localPubKey: t.key.GetPublic(),
        // Outbound connections are clients.
        isClient: true,
        logger:   t.logger,
    }

    t.logger.Debug("Running handshake for outbound connection", "targetPeer", p)
    if err := conn.runHandshakeSync(ctx); err != nil {
        insecure.Close()
        t.logger.Error("Handshake failed", "error", err)
        return nil, fmt.Errorf("handshake outbound failed: %w", err)
    }

    if p != conn.remote {
        insecure.Close()
        t.logger.Error("Remote peer ID mismatch", "expected", p, "received", conn.remote)
        return nil, fmt.Errorf("remote peer sent unexpected peer ID. expected=%s received=%s", p, conn.remote)
    }

    t.logger.Debug("Outbound connection secured", "remotePeer", conn.remote)
    return newBufferConn(conn), nil
}

// ID returns the protocol ID for our transport.
func (t *Transport) ID() protocol.ID {
    return protocol.ID(ID)
}

// Conn represents our secure connection.
type Conn struct {
    net.Conn                          // underlying connection
    local, remote             peer.ID // local and remote peer IDs
    localPubKey, remotePubKey ci.PubKey
    // The shared symmetric keys derived from the key exchange.
    authKey *SecretKey
    encKey1 *SecretKey
    encKey2 *SecretKey
    // isClient indicates whether this connection was initiated outbound (client role)
    isClient bool
    // Logger for the connection
    logger Logger
}

// --- Handshake: Identity exchange and X-Wing-based key exchange ---

// runHandshakeSync first performs an exchange of identity (using your existing pb.Exchange)
// and then calls runHybridHandshake which we now rework to use Cloudflare's X-Wing KEM.
func (c *Conn) runHandshakeSync(ctx context.Context) error {
    // (1) Identity exchange phase.
    msg, err := makeExchangeMessage(c.localPubKey)
    if err != nil {
        return fmt.Errorf("creating exchange message: %w", err)
    }

    c.logger.Debug("Sending identity exchange message")
    remoteMsg, err := readWriteMsg(c.Conn, msg)
    if err != nil {
        return fmt.Errorf("exchange message failed: %w", err)
    }
    c.logger.Debug("Received identity exchange message")

    remotePubkey, err := ci.PublicKeyFromProto(remoteMsg.Pubkey)
    if err != nil {
        return fmt.Errorf("failed to parse remote public key: %w", err)
    }

    remoteID, err := peer.IDFromBytes(remoteMsg.Id)
    if err != nil {
        return fmt.Errorf("failed to derive remote peer id: %w", err)
    }

    if !remoteID.MatchesPublicKey(remotePubkey) {
        calculatedID, _ := peer.IDFromPublicKey(remotePubkey)
        c.logger.Error("Remote peer ID mismatch", "received", remoteID, "calculated", calculatedID)
        return fmt.Errorf("remote peer id mismatch: received=%s calculated=%s", remoteID, calculatedID)
    }

    c.remotePubKey = remotePubkey
    c.remote = remoteID
    c.logger.Debug("Identity exchange complete", "remotePeer", c.remote)

    // (2) X-Wing KEM-based key exchange.
    // We use a client/server role determined by a constant-time comparison on the raw peer.ID bytes.
    c.logger.Debug("Starting X-Wing handshake", "role", map[bool]string{true: "client", false: "server"}[c.isClient])
    if err := c.runHybridHandshake(ctx); err != nil {
        return fmt.Errorf("X-Wing handshake failed: %w", err)
    }
    c.logger.Debug("X-Wing handshake completed successfully")

    return nil
}

// runHybridHandshake implements a key exchange using Cloudflare's X-Wing KEM.
// Role determination: if c.local < c.remote (using bytes.Compare) then act as client.
func (c *Conn) runHybridHandshake(ctx context.Context) error {
    w := msgio.NewVarintWriter(c.Conn)
    r := msgio.NewVarintReaderSize(c.Conn, maxMessageSize)

    if c.isClient {
        // Client role.
        c.logger.Debug("Starting X-Wing handshake as client")

        // (a) Read the server's ephemeral X-Wing public key.
        serverPub, err := r.ReadMsg()
        if err != nil {
            return fmt.Errorf("client: failed to read server ephemeral public key: %w", err)
        }
        c.logger.Debug("Received server ephemeral public key", "size", len(serverPub))

        if len(serverPub) != xwing.PublicKeySize {
            return fmt.Errorf("client: invalid server ephemeral public key size: got %d", len(serverPub))
        }

        // (b) Encapsulate using the server's ephemeral public key.
        c.logger.Debug("Encapsulating with server's ephemeral key")
        sharedKey, ct, err := xwing.Encapsulate(serverPub, nil)
        if err != nil {
            return fmt.Errorf("client: encapsulation failed: %w", err)
        }

        // (c) Send the encapsulation ciphertext to the server.
        c.logger.Debug("Sending encapsulation ciphertext to server", "size", len(ct))
        if err := w.WriteMsg(ct); err != nil {
            return fmt.Errorf("client: failed to write ciphertext: %w", err)
        }

        // (d) Derive symmetric keys from the shared key.
        c.logger.Debug("Deriving symmetric keys from shared key")
        authKey, encKey1, encKey2, err := deriveFromSharedKey(sharedKey)
        if err != nil {
            return fmt.Errorf("client: key derivation failed: %w", err)
        }
        c.authKey = authKey
        c.encKey1 = encKey1
        c.encKey2 = encKey2

    } else {
        // Server role.
        c.logger.Debug("Starting X-Wing handshake as server")

        // (a) Generate an ephemeral X-Wing key pair.
        c.logger.Debug("Generating ephemeral X-Wing key pair")
        sk, pk, err := xwing.GenerateKeyPair(nil)
        if err != nil {
            return fmt.Errorf("server: GenerateKeyPair failed: %w", err)
        }

        // (b) Send the ephemeral public key.
        pubBuf := make([]byte, xwing.PublicKeySize)
        pk.Pack(pubBuf)
        c.logger.Debug("Sending ephemeral public key to client", "size", len(pubBuf))
        if err := w.WriteMsg(pubBuf); err != nil {
            return fmt.Errorf("server: failed to send ephemeral public key: %w", err)
        }

        // (c) Wait for the encapsulation ciphertext from the client.
        ct, err := r.ReadMsg()
        if err != nil {
            return fmt.Errorf("server: failed to read ciphertext: %w", err)
        }
        c.logger.Debug("Received encapsulation ciphertext from client", "size", len(ct))

        if len(ct) != xwing.CiphertextSize {
            return fmt.Errorf("server: invalid ciphertext size: got %d", len(ct))
        }

        // (d) Pack the private key for decapsulation.
        skBuf := make([]byte, xwing.PrivateKeySize)
        sk.Pack(skBuf)

        // (e) Decapsulate the ciphertext to get the shared key.
        c.logger.Debug("Decapsulating ciphertext to get shared key")
        sharedKey := xwing.Decapsulate(ct, skBuf)

        // (f) Derive symmetric keys from the shared key.
        c.logger.Debug("Deriving symmetric keys from shared key")
        authKey, encKey1, encKey2, err := deriveFromSharedKey(sharedKey)
        if err != nil {
            return fmt.Errorf("server: key derivation failed: %w", err)
        }
        c.authKey = authKey
        c.encKey1 = encKey1
        c.encKey2 = encKey2
    }

    return nil
}

// makeExchangeMessage creates a pb.Exchange message containing our identity info.
func makeExchangeMessage(pubkey ci.PubKey) (*pb.Exchange, error) {
    keyMsg, err := ci.PublicKeyToProto(pubkey)
    if err != nil {
        return nil, fmt.Errorf("failed to convert public key to proto: %w", err)
    }

    id, err := peer.IDFromPublicKey(pubkey)
    if err != nil {
        return nil, fmt.Errorf("failed to derive peer ID from public key: %w", err)
    }

    return &pb.Exchange{
        Id:     []byte(id),
        Pubkey: keyMsg,
    }, nil
}

// readWriteMsg performs a concurrent write+read for the pb.Exchange message.
func readWriteMsg(rw io.ReadWriter, out *pb.Exchange) (*pb.Exchange, error) {
    outBytes, err := proto.Marshal(out)
    if err != nil {
        return nil, fmt.Errorf("failed to marshal exchange message: %w", err)
    }

    wresult := make(chan error, 1)
    go func() {
        w := msgio.NewVarintWriter(rw)
        wresult <- w.WriteMsg(outBytes)
        close(wresult)
    }()

    r := msgio.NewVarintReaderSize(rw, maxMessageSize)
    b, err1 := r.ReadMsg()
    err2 := <-wresult

    if err1 != nil {
        return nil, fmt.Errorf("failed to read remote exchange message: %w", err1)
    }

    if err2 != nil {
        r.ReleaseMsg(b)
        return nil, fmt.Errorf("failed to write local exchange message: %w", err2)
    }

    inMsg := new(pb.Exchange)
    if err := proto.Unmarshal(b, inMsg); err != nil {
        return nil, fmt.Errorf("failed to unmarshal remote exchange: %w", err)
    }

    return inMsg, nil
}

// The Read and Write methods below provide transparent encryption/decryption
// using the established symmetric keys. They call Encrypt/Decrypt defined in crypto.go.

func (c *Conn) Read(b []byte) (n int, err error) {
    r := msgio.NewVarintReaderSize(c.Conn, MaxMessageSize)
    msg, err := r.ReadMsg()
    if err != nil {
        return 0, err
    }
    defer r.ReleaseMsg(msg)

    var plaintext []byte
    if c.encKey1 != nil {
        em, err := deserializeEncryptedMessage(msg)
        if err != nil {
            return 0, fmt.Errorf("failed to deserialize encrypted message: %w", err)
        }
        plaintext, err = Decrypt(em, c.encKey1, c.encKey2, c.authKey)
        if err != nil {
            return 0, fmt.Errorf("failed to decrypt message: %w", err)
        }
    } else {
        plaintext = msg
    }

    n = copy(b, plaintext)
    if n < len(plaintext) {
        return 0, fmt.Errorf("buffer too small: got %d, need %d", n, len(plaintext))
    }
    return n, nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
    var msg []byte
    if c.encKey1 != nil {
        em, err := Encrypt(b, c.encKey1, c.encKey2, c.authKey)
        if err != nil {
            return 0, fmt.Errorf("failed to encrypt message: %w", err)
        }
        msg = serializeEncryptedMessage(em)
    } else {
        msg = b
    }

    w := msgio.NewVarintWriter(c.Conn)
    if err := w.WriteMsg(msg); err != nil {
        return 0, fmt.Errorf("failed to write encrypted message: %w", err)
    }
    return len(b), nil
}

func (c *Conn) LocalPeer() peer.ID {
    return c.local
}

func (c *Conn) RemotePeer() peer.ID {
    return c.remote
}

func (c *Conn) RemotePublicKey() ci.PubKey {
    return c.remotePubKey
}

func (c *Conn) ConnState() network.ConnectionState {
    return network.ConnectionState{}
}

var _ sec.SecureTransport = (*Transport)(nil)
var _ sec.SecureConn = (*Conn)(nil)
