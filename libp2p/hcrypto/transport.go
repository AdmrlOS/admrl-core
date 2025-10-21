package hcrypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"hash"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/kem/xwing"
	ci "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-msgio"
	"go.uber.org/zap"
	"golang.org/x/crypto/sha3"
)

// exchangeMessage is used to exchange public keys and peer IDs during the handshake.
// It replaces the protobuf `pb.Exchange` message using gob encoding for simplicity and to remove protobuf dependency.
type exchangeMessage struct {
	Id     []byte
	Pubkey []byte
}

// Transport implements sec.SecureTransport.
type Transport struct {
	id     peer.ID
	key    ci.PrivKey
	logger *zap.Logger
}

// TransportOpt is a function that configures a Transport
type TransportOpt func(*Transport)

// WithLogger sets a custom zap logger for the transport
func WithLogger(logger *zap.Logger) TransportOpt {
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
		// Using panic here as it was in the original, but consider error return
		panic(fmt.Errorf("failed to create peer ID from private key: %w", err))
	}
	// Default to a no-op zap logger
	t := &Transport{
		id:     id,
		key:    privKey,
		logger: zap.NewNop(),
	}
	// Apply options
	for _, opt := range opts {
		opt(t)
	}

	// Updated log call site to use zap fields
	t.logger.Info("Transport created", zap.Stringer("id", id))
	return t
}

// SecureInbound creates a secure connection from an inbound net.Conn.
func (t *Transport) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	// Propagate context deadlines.
	if deadline, ok := ctx.Deadline(); ok {
		insecure.SetDeadline(deadline)
		defer insecure.SetDeadline(time.Time{})
	}
	conn := &Conn{ // Conn itself will be the sec.SecureConn
		Conn:         insecure,
		local:        t.id,
		localPubKey:  t.key.GetPublic(),
		localPrivKey: t.key,
		isClient:     false,
		logger:       t.logger,
		// Initialize atomic counter for writes
		writeCounter: atomic.Uint64{},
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
	return conn, nil // Return *Conn directly
}

// SecureOutbound creates a secure connection from an outbound net.Conn.
func (t *Transport) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		insecure.SetDeadline(deadline)
		defer insecure.SetDeadline(time.Time{})
	}
	conn := &Conn{ // Conn itself will be the sec.SecureConn
		Conn:         insecure,
		local:        t.id,
		localPubKey:  t.key.GetPublic(),
		localPrivKey: t.key,
		isClient:     true,
		logger:       t.logger,
		// Initialize atomic counter for writes
		writeCounter: atomic.Uint64{},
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
	return conn, nil
}

func (t *Transport) ID() protocol.ID {
	return protocol.ID(ID)
}

// Conn represents our secure connection.
type Conn struct {
	net.Conn
	local, remote             peer.ID
	localPubKey, remotePubKey ci.PubKey
	localPrivKey              ci.PrivKey
	writeKey                  *SecretKey
	readKey                   *SecretKey
	isClient                  bool
	logger                    *zap.Logger
	msgReader                 msgio.ReadCloser
	msgWriter                 msgio.WriteCloser
	localNonce                []byte
	remoteNonce               []byte
	decryptedMessageBuffer    *bytes.Buffer
	connReadMutex             sync.Mutex
	connWriteMutex            sync.Mutex
	transcriptHasher          hash.Hash

	// For anti-replay protection.
	writeCounter       atomic.Uint64
	readHighestCounter uint64
	readReplayWindow   uint64 // as a bitmap
}

// Close ensures underlying connection and message readers/writers are closed.
func (c *Conn) Close() error {
	// If writeKey or readKey are not nil, clear them.
	if c.writeKey != nil {
		c.writeKey.Clear()
		c.writeKey = nil
	}
	if c.readKey != nil {
		c.readKey.Clear()
		c.readKey = nil
	}
	// Consider if msgReader/msgWriter need explicit closing,
	// though msgio typically wraps the net.Conn which is closed here.
	return c.Conn.Close()
}

func (c *Conn) runHandshakeSync(ctx context.Context) error {
	hsWriter := msgio.NewVarintWriter(c.Conn)
	hsReader := msgio.NewVarintReaderSize(c.Conn, maxHandshakeMessageSize)

	c.transcriptHasher = sha3.New256()
	c.transcriptHasher.Write([]byte(ID)) // Bind protocol ID to transcript
	c.logger.Debug("Starting optimized handshake process")

	var localNonce, remoteNonce []byte
	var localIDBytes, remoteIDBytes []byte
	var localIDSig, remoteIDSig []byte
	var serverXWingPKBytes, serverXWingPKSig []byte
	var clientKEMCiphertext []byte
	var sharedKeyFromKEM []byte

	// Defer clearing of sensitive handshake materials
	defer func() {
		if sharedKeyFromKEM != nil {
			secureZero(sharedKeyFromKEM)
		}
		// Other potentially sensitive intermediate variables like skXWingEphBytes are
		// already zeroed in their immediate scope if they were packed xwing private keys.
		// localNonce, remoteNonce etc. could be zeroed here if desired, though less critical
		// than KEM secrets or derived keys.
	}()

	if c.isClient {
		// --- Client Handshake ---

		// Flight 1: Client -> Server (Nonce_C, ID_C_bytes)
		c.logger.Debug("Client: Preparing Flight 1")
		localNonce = make([]byte, 32)
		if _, err := rand.Read(localNonce); err != nil {
			return fmt.Errorf("client: generating nonce: %w", err)
		}
		c.localNonce = localNonce // Store for later use in signing

		var err error
		localIDExchangeMsg, err := makeExchangeMessage(c.localPubKey)
		if err != nil {
			return fmt.Errorf("client: creating local exchange message: %w", err)
		}
		var localIDBuf bytes.Buffer
		if err := gob.NewEncoder(&localIDBuf).Encode(localIDExchangeMsg); err != nil {
			return fmt.Errorf("client: gob-encoding local exchange message: %w", err)
		}
		localIDBytes = localIDBuf.Bytes()

		c.logger.Debug("Client: Sending Nonce_C and ID_C_bytes")
		if err := hsWriter.WriteMsg(localNonce); err != nil {
			return fmt.Errorf("client: writing Nonce_C: %w", err)
		}
		if err := hsWriter.WriteMsg(localIDBytes); err != nil {
			return fmt.Errorf("client: writing ID_C_bytes: %w", err)
		}
		// Add client's initial messages to transcript
		c.transcriptHasher.Write(localNonce)
		c.transcriptHasher.Write(localIDBytes)

		// Flight 2: Server -> Client (Receive Nonce_S, ID_S_bytes, Sig_S, XWPK_S_bytes, XWSig_S)
		c.logger.Debug("Client: Waiting for Flight 2 from Server")
		remoteNonceMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading Nonce_S: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteNonceMsg)
		remoteNonce = make([]byte, len(remoteNonceMsg))
		copy(remoteNonce, remoteNonceMsg)
		c.remoteNonce = remoteNonce // Store for verifying server's signature later? No, server signs its own ID + our Nonce_C

		remoteIDBytesMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading ID_S_bytes: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteIDBytesMsg)
		remoteIDBytes = make([]byte, len(remoteIDBytesMsg))
		copy(remoteIDBytes, remoteIDBytesMsg)

		remoteIDSigMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading Sig_S: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteIDSigMsg)
		remoteIDSig = make([]byte, len(remoteIDSigMsg))
		copy(remoteIDSig, remoteIDSigMsg)

		serverXWingPKBytesMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading XWPK_S_bytes: %w", err)
		}
		defer hsReader.ReleaseMsg(serverXWingPKBytesMsg)
		serverXWingPKBytes = make([]byte, len(serverXWingPKBytesMsg))
		copy(serverXWingPKBytes, serverXWingPKBytesMsg)

		serverXWingPKSigMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading XWSig_S: %w", err)
		}
		defer hsReader.ReleaseMsg(serverXWingPKSigMsg)
		serverXWingPKSig = make([]byte, len(serverXWingPKSigMsg))
		copy(serverXWingPKSig, serverXWingPKSigMsg)
		c.logger.Debug("Client: Received all messages from Server's Flight 2")

		// Process Server's messages from Flight 2
		remoteExchangeMsgS := new(exchangeMessage)
		idBuf := bytes.NewBuffer(remoteIDBytes)
		if err := gob.NewDecoder(idBuf).Decode(remoteExchangeMsgS); err != nil {
			return fmt.Errorf("client: unmarshalling server's exchange message: %w", err)
		}
		c.remotePubKey, err = ci.UnmarshalPublicKey(remoteExchangeMsgS.Pubkey)
		if err != nil {
			return fmt.Errorf("client: parsing server's public key: %w", err)
		}
		c.remote, err = peer.IDFromBytes(remoteExchangeMsgS.Id)
		if err != nil {
			return fmt.Errorf("client: deriving server's peer ID: %w", err)
		}
		if !c.remote.MatchesPublicKey(c.remotePubKey) {
			return errors.New("client: server peer ID does not match its public key")
		}

		// Verify Sig_S (server's sig over its ID_S_bytes || Nonce_C)
		serverDataToVerify := append(append([]byte{}, remoteIDBytes...), localNonce...)
		sigOk, err := c.remotePubKey.Verify(serverDataToVerify, remoteIDSig)
		if err != nil || !sigOk {
			return fmt.Errorf("client: verifying server's identity signature failed (ok=%t): %w", sigOk, err)
		}
		c.logger.Debug("Client: Server's identity signature verified")

		// Verify XWSig_S (server's sig over its XWPK_S_bytes)
		sigOk, err = c.remotePubKey.Verify(serverXWingPKBytes, serverXWingPKSig)
		if err != nil || !sigOk {
			return fmt.Errorf("client: verifying server's X-Wing PK signature failed (ok=%t): %w", sigOk, err)
		}
		c.logger.Debug("Client: Server's X-Wing PK signature verified")
		if len(serverXWingPKBytes) != xwing.PublicKeySize {
			return fmt.Errorf("client: invalid server X-Wing PK size: got %d", len(serverXWingPKBytes))
		}

		// Add server's flight 2 messages to transcript (Nonce_S, ID_S_bytes, Sig_S, XWPK_S_bytes, XWSig_S)
		// Canonical order: N_c (done), N_s, ID_c (done), Sig_c (later), ID_s, Sig_s, XWPK_s, Sig_s(XWPK_s), CT_kem (later)
		c.transcriptHasher.Write(remoteNonce) // Nonce_S
		// ID_C_bytes already written
		// Sig_C will be written when generated
		c.transcriptHasher.Write(remoteIDBytes)      // ID_S_bytes
		c.transcriptHasher.Write(remoteIDSig)        // Sig_S
		c.transcriptHasher.Write(serverXWingPKBytes) // XWPK_S_bytes
		c.transcriptHasher.Write(serverXWingPKSig)   // XWSig_S(XWPK_S)

		// Flight 3: Client -> Server (Sig_C, CT_CS, EncClientFinished)
		c.logger.Debug("Client: Preparing Flight 3")
		// Create Sig_C (client's sig over its ID_C_bytes || Nonce_S)
		clientDataToSign := append(append([]byte{}, localIDBytes...), remoteNonce...)
		localIDSig, err = c.localPrivKey.Sign(clientDataToSign)
		if err != nil {
			return fmt.Errorf("client: signing own identity: %w", err)
		}

		// Encapsulate KEM
		var kemCT []byte
		sharedKeyFromKEM, kemCT, err = xwing.Encapsulate(serverXWingPKBytes, nil)
		if err != nil {
			return fmt.Errorf("client: KEM encapsulation failed: %w", err)
		}
		clientKEMCiphertext = kemCT

		// Add client's remaining contributions to transcript before key derivation
		// Order: Sig_C, CT_kem
		c.transcriptHasher.Write(localIDSig)          // Sig_C
		c.transcriptHasher.Write(clientKEMCiphertext) // CT_CS

		// Derive keys
		finalTranscriptHash := c.transcriptHasher.Sum(nil)
		c.logger.Debug("Client: Final transcript hash for KDF", zap.Binary("hash", finalTranscriptHash))
		c.writeKey, c.readKey, err = deriveSecureKeys(sharedKeyFromKEM, finalTranscriptHash, c.isClient)
		if err != nil {
			return fmt.Errorf("client: key derivation failed: %w", err)
		}
		c.logger.Info("Client: Symmetric keys derived")

		// Encrypt ClientFinished
		handshakeNonce := make([]byte, NonceSize)
		if _, err := rand.Read(handshakeNonce); err != nil {
			return fmt.Errorf("client: generating nonce for finished message: %w", err)
		}
		encClientFinishedMsg, err := Encrypt([]byte(KeyConfirmationClientFinished), c.writeKey, handshakeNonce)
		if err != nil {
			return fmt.Errorf("client: encrypting finished message: %w", err)
		}

		c.logger.Debug("Client: Sending Sig_C, CT_CS, EncClientFinished")
		if err := hsWriter.WriteMsg(localIDSig); err != nil {
			return fmt.Errorf("client: writing Sig_C: %w", err)
		}
		if err := hsWriter.WriteMsg(clientKEMCiphertext); err != nil {
			return fmt.Errorf("client: writing CT_CS: %w", err)
		}
		if err := hsWriter.WriteMsg(serializeEncryptedMessage(encClientFinishedMsg)); err != nil {
			return fmt.Errorf("client: writing EncClientFinished: %w", err)
		}

		// Flight 4: Server -> Client (Receive EncServerFinished)
		c.logger.Debug("Client: Waiting for Flight 4 (EncServerFinished)")
		encServerFinishedMsgBytes, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("client: reading EncServerFinished: %w", err)
		}
		defer hsReader.ReleaseMsg(encServerFinishedMsgBytes)

		emServerFinished, err := deserializeEncryptedMessage(encServerFinishedMsgBytes)
		if err != nil {
			return fmt.Errorf("client: deserializing server finished: %w", err)
		}
		decServerFinished, err := Decrypt(emServerFinished, c.readKey)
		if err != nil {
			return fmt.Errorf("client: decrypting server finished: %w", err)
		}
		if !bytes.Equal(decServerFinished, []byte(KeyConfirmationServerFinished)) {
			return errors.New("client: server key confirmation failed: message mismatch")
		}
		c.logger.Info("Client: Server key confirmation successful. Handshake complete.")

	} else {
		// --- Server Handshake ---

		// Flight 1: Client -> Server (Receive Nonce_C, ID_C_bytes)
		c.logger.Debug("Server: Waiting for Flight 1 from Client")
		remoteNonceMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("server: reading Nonce_C: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteNonceMsg)
		remoteNonce = make([]byte, len(remoteNonceMsg))
		copy(remoteNonce, remoteNonceMsg)
		c.remoteNonce = remoteNonce

		remoteIDBytesMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("server: reading ID_C_bytes: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteIDBytesMsg)
		remoteIDBytes = make([]byte, len(remoteIDBytesMsg))
		copy(remoteIDBytes, remoteIDBytesMsg)
		c.logger.Debug("Server: Received Nonce_C and ID_C_bytes from Client")

		// Add client's initial messages to transcript
		c.transcriptHasher.Write(remoteNonce)   // Nonce_C
		c.transcriptHasher.Write(remoteIDBytes) // ID_C_bytes

		// Process Client's ID
		remoteExchangeMsgC := new(exchangeMessage)
		idBuf := bytes.NewBuffer(remoteIDBytes)
		if err := gob.NewDecoder(idBuf).Decode(remoteExchangeMsgC); err != nil {
			return fmt.Errorf("server: unmarshalling client's exchange message: %w", err)
		}
		c.remotePubKey, err = ci.UnmarshalPublicKey(remoteExchangeMsgC.Pubkey)
		if err != nil {
			return fmt.Errorf("server: parsing client's public key: %w", err)
		}
		c.remote, err = peer.IDFromBytes(remoteExchangeMsgC.Id)
		if err != nil {
			return fmt.Errorf("server: deriving client's peer ID: %w", err)
		}
		if !c.remote.MatchesPublicKey(c.remotePubKey) {
			return errors.New("server: client peer ID does not match its public key")
		}

		// Flight 2: Server -> Client (Nonce_S, ID_S_bytes, Sig_S, XWPK_S_bytes, XWSig_S)
		c.logger.Debug("Server: Preparing Flight 2")
		localNonce = make([]byte, 32)
		if _, err := rand.Read(localNonce); err != nil {
			return fmt.Errorf("server: generating Nonce_S: %w", err)
		}
		c.localNonce = localNonce

		localIDExchangeMsg, err := makeExchangeMessage(c.localPubKey)
		if err != nil {
			return fmt.Errorf("server: creating local exchange message: %w", err)
		}
		var localIDBuf bytes.Buffer
		if err := gob.NewEncoder(&localIDBuf).Encode(localIDExchangeMsg); err != nil {
			return fmt.Errorf("server: gob-encoding local exchange message: %w", err)
		}
		localIDBytes = localIDBuf.Bytes()

		// Create Sig_S (server's sig over its ID_S_bytes || Nonce_C)
		serverDataToSign := append(append([]byte{}, localIDBytes...), remoteNonce...)
		localIDSig, err = c.localPrivKey.Sign(serverDataToSign)
		if err != nil {
			return fmt.Errorf("server: signing own identity: %w", err)
		}

		// Generate X-Wing ephemeral keys
		skXWingEph, pkXWingEph, err := xwing.GenerateKeyPair(nil)
		if err != nil {
			return fmt.Errorf("server: generating X-Wing KEM pair: %w", err)
		}
		// Ensure skXWingEph is zeroed after use (it is, via skXWingEphBytes in decapsulate path)

		serverXWingPKBytes = make([]byte, xwing.PublicKeySize)
		pkXWingEph.Pack(serverXWingPKBytes)

		serverXWingPKSig, err = c.localPrivKey.Sign(serverXWingPKBytes)
		if err != nil {
			return fmt.Errorf("server: signing X-Wing PK: %w", err)
		}

		// Add server's flight 2 messages to transcript
		// Order: N_s, ID_s, Sig_s, XWPK_s, Sig_s(XWPK_s)
		c.transcriptHasher.Write(localNonce) // Nonce_S
		// ID_C_bytes already written. Sig_C comes from client later
		c.transcriptHasher.Write(localIDBytes)       // ID_S_bytes
		c.transcriptHasher.Write(localIDSig)         // Sig_S
		c.transcriptHasher.Write(serverXWingPKBytes) // XWPK_S_bytes
		c.transcriptHasher.Write(serverXWingPKSig)   // XWSig_S(XWPK_S)
		// CT_kem comes from client later

		c.logger.Debug("Server: Sending Nonce_S, ID_S_bytes, Sig_S, XWPK_S_bytes, XWSig_S")
		if err := hsWriter.WriteMsg(localNonce); err != nil {
			return fmt.Errorf("server: writing Nonce_S: %w", err)
		}
		if err := hsWriter.WriteMsg(localIDBytes); err != nil {
			return fmt.Errorf("server: writing ID_S_bytes: %w", err)
		}
		if err := hsWriter.WriteMsg(localIDSig); err != nil {
			return fmt.Errorf("server: writing Sig_S: %w", err)
		}
		if err := hsWriter.WriteMsg(serverXWingPKBytes); err != nil {
			return fmt.Errorf("server: writing XWPK_S_bytes: %w", err)
		}
		secureZero(serverXWingPKBytes) // Zero the ephemeral public key bytes after sending and transcripting
		if err := hsWriter.WriteMsg(serverXWingPKSig); err != nil {
			return fmt.Errorf("server: writing XWSig_S: %w", err)
		}

		// Flight 3: Client -> Server (Receive Sig_C, CT_CS, EncClientFinished)
		c.logger.Debug("Server: Waiting for Flight 3 from Client")
		remoteIDSigMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("server: reading Sig_C: %w", err)
		}
		defer hsReader.ReleaseMsg(remoteIDSigMsg)
		remoteIDSig = make([]byte, len(remoteIDSigMsg))
		copy(remoteIDSig, remoteIDSigMsg)

		clientKEMCiphertextMsg, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("server: reading CT_CS: %w", err)
		}
		defer hsReader.ReleaseMsg(clientKEMCiphertextMsg)
		clientKEMCiphertext = make([]byte, len(clientKEMCiphertextMsg))
		copy(clientKEMCiphertext, clientKEMCiphertextMsg)

		encClientFinishedMsgBytes, err := hsReader.ReadMsg()
		if err != nil {
			return fmt.Errorf("server: reading EncClientFinished: %w", err)
		}
		defer hsReader.ReleaseMsg(encClientFinishedMsgBytes)
		c.logger.Debug("Server: Received Sig_C, CT_CS, EncClientFinished from Client")

		// Process Client's messages from Flight 3
		// Verify Sig_C (client's sig over its ID_C_bytes || Nonce_S)
		clientDataToVerify := append(append([]byte{}, remoteIDBytes...), localNonce...)
		sigOk, err := c.remotePubKey.Verify(clientDataToVerify, remoteIDSig)
		if err != nil || !sigOk {
			return fmt.Errorf("server: verifying client's identity signature failed (ok=%t): %w", sigOk, err)
		}
		c.logger.Debug("Server: Client's identity signature verified")

		// Decapsulate KEM
		if len(clientKEMCiphertext) != xwing.CiphertextSize {
			return fmt.Errorf("server: invalid client KEM ciphertext size: got %d", len(clientKEMCiphertext))
		}
		skXWingEphBytes := make([]byte, xwing.PrivateKeySize)
		skXWingEph.Pack(skXWingEphBytes)
		skXWingEph = nil // The object's contents are packed; dereference the object now.
		sharedKeyFromKEM = xwing.Decapsulate(clientKEMCiphertext, skXWingEphBytes)
		secureZero(skXWingEphBytes) // Crucial: Zero the packed private key bytes

		// Add client's remaining contributions to transcript before key derivation
		// Order: Sig_C, CT_kem
		c.transcriptHasher.Write(remoteIDSig)         // Sig_C
		c.transcriptHasher.Write(clientKEMCiphertext) // CT_CS

		// Derive keys
		finalTranscriptHash := c.transcriptHasher.Sum(nil)
		c.logger.Debug("Server: Final transcript hash for KDF", zap.Binary("hash", finalTranscriptHash))
		c.writeKey, c.readKey, err = deriveSecureKeys(sharedKeyFromKEM, finalTranscriptHash, c.isClient)
		if err != nil {
			return fmt.Errorf("server: key derivation failed: %w", err)
		}
		c.logger.Info("Server: Symmetric keys derived")

		// Decrypt and Verify ClientFinished
		emClientFinished, err := deserializeEncryptedMessage(encClientFinishedMsgBytes)
		if err != nil {
			return fmt.Errorf("server: deserializing client finished: %w", err)
		}
		decClientFinished, err := Decrypt(emClientFinished, c.readKey)
		if err != nil {
			return fmt.Errorf("server: decrypting client finished: %w", err)
		}
		if !bytes.Equal(decClientFinished, []byte(KeyConfirmationClientFinished)) {
			return errors.New("server: client key confirmation failed: message mismatch")
		}
		c.logger.Debug("Server: Client key confirmation successful")

		// Flight 4: Server -> Client (Send EncServerFinished)
		c.logger.Debug("Server: Preparing Flight 4 (EncServerFinished)")
		handshakeNonce := make([]byte, NonceSize)
		if _, err := rand.Read(handshakeNonce); err != nil {
			return fmt.Errorf("server: generating nonce for finished message: %w", err)
		}
		encServerFinishedMsg, err := Encrypt([]byte(KeyConfirmationServerFinished), c.writeKey, handshakeNonce)
		if err != nil {
			return fmt.Errorf("server: encrypting server finished: %w", err)
		}

		c.logger.Debug("Server: Sending EncServerFinished")
		if err := hsWriter.WriteMsg(serializeEncryptedMessage(encServerFinishedMsg)); err != nil {
			return fmt.Errorf("server: writing EncServerFinished: %w", err)
		}
		c.logger.Info("Server: Handshake complete.")
	}

	// If we reached here, handshake is successful.
	// Set up persistent msgio Reader/Writer for application data.

	// Counter for anti-replay needs to start at 0.
	// We increment it before using, so the first counter used will be 0.
	c.writeCounter.Store(0)

	if msgErr := c.initMsgIO(); msgErr != nil {
		return fmt.Errorf("failed to initialize message I/O: %w", msgErr)
	}

	c.logger.Debug("Optimized handshake completed successfully, keys established and confirmed.")
	return nil
}

// initMsgIO initializes the message reader and writer for application data.
// This should be called after a successful handshake when keys are established.
func (c *Conn) initMsgIO() error {
	if c.writeKey == nil || c.readKey == nil {
		return errors.New("cannot initialize message I/O without established keys")
	}
	// These use the *underlying* c.Conn.
	c.msgReader = msgio.NewVarintReaderSize(c.Conn, MaxMessageSize) // MaxMessageSize for payload
	c.msgWriter = msgio.NewVarintWriter(c.Conn)
	return nil
}

// makeExchangeMessage creates the structure used for exchanging identity information.
func makeExchangeMessage(pubkey ci.PubKey) (*exchangeMessage, error) {
	marshaledPubkey, err := ci.MarshalPublicKey(pubkey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	id, err := peer.IDFromPublicKey(pubkey)
	if err != nil {
		return nil, fmt.Errorf("failed to derive peer ID from public key: %w", err)
	}
	return &exchangeMessage{
		Id:     []byte(id),
		Pubkey: marshaledPubkey,
	}, nil
}

// checkNonce validates the incoming nonce against a sliding window to prevent replays.
// This MUST be called within a lock (e.g., c.connReadMutex).
func (c *Conn) checkNonce(nonce []byte) error {
	const windowSize = 64
	if len(nonce) != NonceSize {
		return fmt.Errorf("invalid nonce size for replay check: %d", len(nonce))
	}
	// The nonce has 4 zero bytes followed by a 64-bit counter.
	counter := binary.BigEndian.Uint64(nonce[4:])

	if counter > c.readHighestCounter {
		// This is a new message with a higher counter.
		diff := counter - c.readHighestCounter
		if diff >= windowSize {
			// The jump is too large, reset the window.
			c.readReplayWindow = 1
		} else {
			c.readReplayWindow <<= diff
			c.readReplayWindow |= 1
		}
		c.readHighestCounter = counter
		return nil
	}

	// This is an older message, check if it's a replay or too old.
	diff := c.readHighestCounter - counter
	if diff >= windowSize {
		return fmt.Errorf("old message received: counter %d outside window (highest: %d)", counter, c.readHighestCounter)
	}

	mask := uint64(1) << diff
	if (c.readReplayWindow & mask) != 0 {
		return fmt.Errorf("replayed message received: counter %d", counter)
	}

	// Mark as seen
	c.readReplayWindow |= mask
	return nil
}
func (c *Conn) Read(b []byte) (n int, err error) {
	c.connReadMutex.Lock()
	defer c.connReadMutex.Unlock()

	if c.decryptedMessageBuffer == nil {
		c.decryptedMessageBuffer = bytes.NewBuffer(make([]byte, 0, MaxMessageSize))
	}

	if c.decryptedMessageBuffer.Len() == 0 {
		if c.msgReader == nil {
			// This could happen if Read is called on a Conn before handshake completes
			// or if initMsgIO failed or wasn't called.
			return 0, errors.New("connection not fully initialized for reading (missing application msgReader)")
		}
		if c.readKey == nil {
			c.logger.Error("Read attempt on unkeyed connection (readKey is nil)")
			return 0, errors.New("read attempt on unkeyed connection: missing read key")
		}

		encryptedMsgBytes, errRead := c.msgReader.ReadMsg()
		if errRead != nil {
			return 0, errRead
		}
		defer c.msgReader.ReleaseMsg(encryptedMsgBytes)

		em, errDes := deserializeEncryptedMessage(encryptedMsgBytes)
		if errDes != nil {
			return 0, fmt.Errorf("failed to deserialize encrypted message: %w", errDes)
		}

		// Anti-replay check using a sliding window.
		// Note: handshake 'finished' messages use random nonces and are handled
		// before this Read method is used for application data. Handshake
		// messages don't use this `Read` function.
		if err := c.checkNonce(em.Nonce); err != nil {
			return 0, err
		}

		plaintext, errDec := Decrypt(em, c.readKey)
		if errDec != nil {
			return 0, fmt.Errorf("failed to decrypt message: %w", errDec)
		}
		c.decryptedMessageBuffer.Reset()
		c.decryptedMessageBuffer.Write(plaintext)
	}

	return c.decryptedMessageBuffer.Read(b)
}

func (c *Conn) Write(b []byte) (n int, err error) {
	c.connWriteMutex.Lock()
	defer c.connWriteMutex.Unlock()

	if c.msgWriter == nil {
		// Similar to Read, check for proper initialization
		return 0, errors.New("connection not fully initialized for writing (missing application msgWriter)")
	}
	if c.writeKey == nil {
		c.logger.Error("Write attempt on unkeyed connection (writeKey is nil)")
		return 0, errors.New("write attempt on unkeyed connection: missing write key")
	}

	// Anti-replay: use a monotonic counter for the nonce.
	counter := c.writeCounter.Add(1) - 1 // Get-and-increment, starts at 0.
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], counter) // Use last 8 bytes for counter, first 4 are 0.
	em, errEnc := Encrypt(b, c.writeKey, nonce)
	if errEnc != nil {
		return 0, fmt.Errorf("failed to encrypt message: %w", errEnc)
	}
	msg := serializeEncryptedMessage(em)

	if err := c.msgWriter.WriteMsg(msg); err != nil {
		return 0, fmt.Errorf("failed to write application message: %w", err)
	}
	return len(b), nil
}

// LocalPeer returns our peer ID.
func (c *Conn) LocalPeer() peer.ID {
	return c.local
}

// LocalPrivateKey returns our libp2p private key.
func (c *Conn) LocalPrivateKey() ci.PrivKey { // ci is "github.com/libp2p/go-libp2p/core/crypto"
	return c.localPrivKey
}

// RemotePeer returns the peer ID of the remote peer.
func (c *Conn) RemotePeer() peer.ID {
	return c.remote
}

// RemotePublicKey returns the public key of the remote peer.
func (c *Conn) RemotePublicKey() ci.PubKey { // ci is "github.com/libp2p/go-libp2p/core/crypto"
	return c.remotePubKey
}

// ConnState returns information about the connection state.
func (c *Conn) ConnState() network.ConnectionState {
	return network.ConnectionState{
		Security: ID, // Use the constant ID ("/libp2p/xwing-dilithium-chacha/1.0.0")
		// Potentially add other fields like Transport, StreamMultiplexer, etc. if known/relevant
		// เช่น:
		// Opened:      true, // Or some timestamp indicating when it was secured
		// Multiplexer: "",   // If a stream muxer is negotiated on top
		// Transport: "tcp", // Or underlying transport
	}
}

// Ensure interfaces are satisfied
var _ sec.SecureTransport = (*Transport)(nil)

// Ensure *Conn satisfies net.Conn (implicitly done via embedding) and sec.SecureConn properties called directly on it
var _ sec.SecureConn = (*Conn)(nil)
