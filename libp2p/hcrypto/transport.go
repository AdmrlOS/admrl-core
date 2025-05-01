package hcrypto

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/cloudflare/circl/kem/xwing"
	ci "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	pb "github.com/libp2p/go-libp2p/core/sec/insecure/pb"
	"github.com/libp2p/go-msgio"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// Transport implements sec.SecureTransport.
type Transport struct {
	id     peer.ID
	key    ci.PrivKey
	logger *zap.Logger // Changed type to *zap.Logger
}

// TransportOpt is a function that configures a Transport
type TransportOpt func(*Transport)

// WithLogger sets a custom zap logger for the transport
func WithLogger(logger *zap.Logger) TransportOpt { // Changed parameter type to *zap.Logger
	return func(t *Transport) {
		if logger != nil {
			t.logger = logger
		}
	}
}

// New creates a new Transport with the given private key and optional configuration.
func New(privKey ci.PrivKey, opts ...TransportOpt) *Transport {
	fmt.Println("HIIII\n\n\n")
	id, err := peer.IDFromPrivateKey(privKey)
	if err != nil {
		// Using panic here as it was in the original, but consider error return
		panic(fmt.Errorf("failed to create peer ID from private key: %w", err))
	}
	// Default to a no-op zap logger
	t := &Transport{
		id:     id,
		key:    privKey,
		logger: zap.NewNop(), // Changed default logger to zap.NewNop()
	}
	// Apply options
	for _, opt := range opts {
		opt(t)
	}

	// Updated log call site to use zap fields
	t.logger.Info("Transport created", zap.Stringer("id", id))
	return t
}

// --- The rest of the code remains unchanged except for the logger call sites below ---

// bufferConn remains unchanged
type bufferConn struct {
	*Conn    // Renamed _Conn to Conn assuming it was a typo or placeholder
	readBuf  bytes.Buffer
	writeBuf bytes.Buffer
	readMu   sync.Mutex
	writeMu  sync.Mutex
}

// Assuming _Conn was a placeholder/typo for Conn
func newBufferConn(c *Conn) *bufferConn { // Changed _Conn to *Conn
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
		logger:   t.logger, // Pass the zap logger down
	}
	t.logger.Debug("Running handshake for inbound connection")

	if err := conn.runHandshakeSync(ctx); err != nil {
		insecure.Close()

		t.logger.Error("Handshake failed", zap.Error(err))
		return nil, fmt.Errorf("handshake inbound failed: %w", err)
	}

	if p != "" && p != conn.remote {
		insecure.Close()

		t.logger.Error("Remote peer ID mismatch", zap.Stringer("expected", p), zap.Stringer("received", conn.remote))
		return nil, fmt.Errorf("remote peer sent unexpected peer ID. expected=%s received=%s", p, conn.remote)
	}
	t.logger.Debug("Inbound connection secured", zap.Stringer("remotePeer", conn.remote))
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
		logger:   t.logger, // Pass the zap logger down
	}
	t.logger.Debug("Running handshake for outbound connection", zap.Stringer("targetPeer", p))

	if err := conn.runHandshakeSync(ctx); err != nil {
		insecure.Close()

		t.logger.Error("Handshake failed", zap.Error(err))
		return nil, fmt.Errorf("handshake outbound failed: %w", err)
	}

	if p != conn.remote {
		insecure.Close()

		t.logger.Error("Remote peer ID mismatch", zap.Stringer("expected", p), zap.Stringer("received", conn.remote))
		return nil, fmt.Errorf("remote peer sent unexpected peer ID. expected=%s received=%s", p, conn.remote)
	}
	t.logger.Debug("Outbound connection secured", zap.Stringer("remotePeer", conn.remote))
	return newBufferConn(conn), nil
}

func (t *Transport) ID() protocol.ID {
	return protocol.ID(ID)
}

// Conn represents our secure connection.
type Conn struct {
	net.Conn                          // underlying connection
	local, remote             peer.ID // local and remote peer IDs
	localPubKey, remotePubKey ci.PubKey
	// The shared symmetric keys derived from the key exchange.
	authKey *SecretKey // Needs to be defined or imported
	encKey1 *SecretKey // Needs to be defined or imported
	encKey2 *SecretKey // Needs to be defined or imported
	// isClient indicates whether this connection was initiated outbound (client role)
	isClient bool
	// Logger for the connection
	logger *zap.Logger // Changed type to *zap.Logger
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

	remoteMsg, err := readWriteMsg(c.Conn, msg) // Pass *Conn, not *pb.Exchange assuming func signature change
	if err != nil {
		// Note: No specific logger call here in original, adding one potentially helpful
		c.logger.Error("Identity exchange read/write failed", zap.Error(err))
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

		c.logger.Error("Remote peer ID mismatch during handshake",
			zap.Stringer("received", remoteID),
			zap.Stringer("calculated", calculatedID),
		)
		return fmt.Errorf("remote peer id mismatch: received=%s calculated=%s", remoteID, calculatedID)
	}
	c.remotePubKey = remotePubkey
	c.remote = remoteID
	c.logger.Debug("Identity exchange complete", zap.Stringer("remotePeer", c.remote))

	// (2) X-Wing KEM-based key exchange.
	// We use a client/server role determined by a constant-time comparison on the raw peer.ID bytes.
	roleStr := "server"
	if c.isClient {
		roleStr = "client"
	}
	c.logger.Debug("Starting X-Wing handshake", zap.String("role", roleStr))

	if err := c.runHybridHandshake(ctx); err != nil {
		// Note: No specific logger call here in original, adding one potentially helpful
		c.logger.Error("X-Wing handshake failed", zap.Error(err))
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
			// Note: No specific logger call here in original, adding one potentially helpful
			c.logger.Error("Client failed to read server ephemeral public key", zap.Error(err))
			return fmt.Errorf("client: failed to read server ephemeral public key: %w", err)
		}
		defer r.ReleaseMsg(serverPub) // Ensure message buffer is released

		c.logger.Debug("Received server ephemeral public key", zap.Int("size", len(serverPub)))

		if len(serverPub) != xwing.PublicKeySize {
			err = fmt.Errorf("client: invalid server ephemeral public key size: got %d", len(serverPub))
			c.logger.Error("Invalid server key size", zap.Error(err))
			return err
		}

		// (b) Encapsulate using the server's ephemeral public key.
		c.logger.Debug("Encapsulating with server's ephemeral key")
		sharedKey, ct, err := xwing.Encapsulate(serverPub, nil)
		if err != nil {
			c.logger.Error("Client encapsulation failed", zap.Error(err))
			return fmt.Errorf("client: encapsulation failed: %w", err)
		}

		// (c) Send the encapsulation ciphertext to the server.

		c.logger.Debug("Sending encapsulation ciphertext to server", zap.Int("size", len(ct)))
		if err := w.WriteMsg(ct); err != nil {
			c.logger.Error("Client failed to write ciphertext", zap.Error(err))
			return fmt.Errorf("client: failed to write ciphertext: %w", err)
		}

		// (d) Derive symmetric keys from the shared key.

		c.logger.Debug("Deriving symmetric keys from shared key (client)")
		authKey, encKey1, encKey2, err := deriveFromSharedKey(sharedKey)
		if err != nil {
			c.logger.Error("Client key derivation failed", zap.Error(err))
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
			c.logger.Error("Server GenerateKeyPair failed", zap.Error(err))
			return fmt.Errorf("server: GenerateKeyPair failed: %w", err)
		}

		// (b) Send the ephemeral public key.
		pubBuf := make([]byte, xwing.PublicKeySize)
		pk.Pack(pubBuf)

		c.logger.Debug("Sending ephemeral public key to client", zap.Int("size", len(pubBuf)))
		if err := w.WriteMsg(pubBuf); err != nil {
			c.logger.Error("Server failed to send ephemeral public key", zap.Error(err))
			return fmt.Errorf("server: failed to send ephemeral public key: %w", err)
		}

		// (c) Wait for the encapsulation ciphertext from the client.
		ct, err := r.ReadMsg()
		if err != nil {
			c.logger.Error("Server failed to read ciphertext", zap.Error(err))
			return fmt.Errorf("server: failed to read ciphertext: %w", err)
		}
		defer r.ReleaseMsg(ct) // Ensure message buffer is released

		c.logger.Debug("Received encapsulation ciphertext from client", zap.Int("size", len(ct)))

		if len(ct) != xwing.CiphertextSize {
			err = fmt.Errorf("server: invalid ciphertext size: got %d", len(ct))
			c.logger.Error("Invalid client ciphertext size", zap.Error(err))
			return err
		}

		// (d) Pack the private key for decapsulation.
		skBuf := make([]byte, xwing.PrivateKeySize)
		sk.Pack(skBuf)

		// (e) Decapsulate the ciphertext to get the shared key.

		c.logger.Debug("Decapsulating ciphertext to get shared key")
		// Note: Decapsulate doesn't return an error in circl's API, relies on key correctness implicitly
		sharedKey := xwing.Decapsulate(ct, skBuf)

		// (f) Derive symmetric keys from the shared key.

		c.logger.Debug("Deriving symmetric keys from shared key (server)")
		authKey, encKey1, encKey2, err := deriveFromSharedKey(sharedKey)
		if err != nil {
			c.logger.Error("Server key derivation failed", zap.Error(err))
			return fmt.Errorf("server: key derivation failed: %w", err)
		}
		c.authKey = authKey
		c.encKey1 = encKey1
		c.encKey2 = encKey2
	}
	return nil
}

// makeExchangeMessage remains unchanged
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

// readWriteMsg - Corrected signature based on usage in runHandshakeSync
// Assuming the previous code meant pb.Exchange, not _pb.Exchange.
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
	// Ensure message buffer is released even on error
	if b != nil {
		defer r.ReleaseMsg(b)
	}
	err2 := <-wresult

	if err1 != nil {
		return nil, fmt.Errorf("failed to read remote exchange message: %w", err1)
	}
	if err2 != nil {
		// Buffer already released by defer if b wasn't nil
		return nil, fmt.Errorf("failed to write local exchange message: %w", err2)
	}

	inMsg := new(pb.Exchange)
	if err := proto.Unmarshal(b, inMsg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal remote exchange: %w", err)
	}
	// Buffer released by defer
	return inMsg, nil
}

// The Read and Write methods below provide transparent encryption/decryption
// using the established symmetric keys. They call Encrypt/Decrypt defined elsewhere.
// No logger calls needed updating here.
func (c *Conn) Read(b []byte) (n int, err error) {
	r := msgio.NewVarintReaderSize(c.Conn, MaxMessageSize) // Used constant MaxMessageSize
	msg, err := r.ReadMsg()
	if err != nil {
		return 0, err
	}
	defer r.ReleaseMsg(msg)

	var plaintext []byte
	if c.encKey1 != nil { // Check if keys are established (handshake complete)
		em, err := deserializeEncryptedMessage(msg)
		if err != nil {
			return 0, fmt.Errorf("failed to deserialize encrypted message: %w", err)
		}
		// Assuming Decrypt uses the keys appropriately
		plaintext, err = Decrypt(em, c.encKey1, c.encKey2, c.authKey)
		if err != nil {
			return 0, fmt.Errorf("failed to decrypt message: %w", err)
		}
	} else {
		// Should not happen if handshake is always run before Read/Write outside handshake itself
		c.logger.Warn("Read called before encryption keys established") // Added warning
		plaintext = msg                                                 // Or return error?
	}

	n = copy(b, plaintext)
	// Handle potential buffer overflow if copy didn't fit everything
	if n < len(plaintext) {
		// This indicates the provided buffer 'b' was too small.
		// Decide on behavior: error, partial read (which copy does), etc.
		// Standard io.Reader behavior suggests filling buffer and returning n, nil
		// but signaling truncation might be useful depending on protocol?
		// The original returned an error, keeping that behavior:
		return n, fmt.Errorf("buffer too small: got %d, need %d", len(b), len(plaintext))
	}
	return n, nil
}

func (c *Conn) Write(b []byte) (n int, err error) {
	var msg []byte
	if c.encKey1 != nil { // Check if keys are established
		// Assuming Encrypt uses the keys appropriately
		em, err := Encrypt(b, c.encKey1, c.encKey2, c.authKey)
		if err != nil {
			return 0, fmt.Errorf("failed to encrypt message: %w", err)
		}
		msg = serializeEncryptedMessage(em)
	} else {
		// Should not happen if handshake is always run before Read/Write outside handshake itself
		c.logger.Warn("Write called before encryption keys established") // Added warning
		msg = b                                                          // Or return error?
	}

	w := msgio.NewVarintWriter(c.Conn)
	if err := w.WriteMsg(msg); err != nil {
		return 0, fmt.Errorf("failed to write message: %w", err)
	}
	return len(b), nil // Write should return length of original data 'b' on success
}

// Methods to satisfy sec.SecureConn interface remain unchanged structurally
func (c *Conn) LocalPeer() peer.ID {
	return c.local
}

func (c *Conn) RemotePeer() peer.ID {
	return c.remote
}

func (c *Conn) RemotePublicKey() ci.PubKey {
	return c.remotePubKey
}

// ConnState provides details about the connection security. (Implementation needed)
func (c *Conn) ConnState() network.ConnectionState {
	// This should reflect the actual state, e.g., negotiated protocol, keys, etc.
	// Returning empty state for now as in original.
	return network.ConnectionState{
		Security: protocol.ID(ID), // Indicate the security protocol ID
		// Potentially add other fields like Transport, StreamMultiplexer, etc. if known/relevant
	}
}

// Ensure interfaces are satisfied
var _ sec.SecureTransport = (*Transport)(nil)

// Ensure *bufferConn satisfies SecureConn if that's what is returned
var _ sec.SecureConn = (*bufferConn)(nil)

// Ensure *Conn satisfies net.Conn (implicitly done via embedding) and sec.SecureConn properties called directly on it
var _ sec.SecureConn = (*Conn)(nil)
