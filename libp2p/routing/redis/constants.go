package redis

const (
	// RedisKeyPeersSuffix is the suffix for the Redis hash storing edge peers.
	RedisKeyPeersSuffix = "admiral_edges"
	// RedisKeyBackendsSuffix is the suffix for the Redis hash storing backend peers.
	RedisKeyBackendsSuffix = "admiral_backends"
	// RedisKeyRelaysSuffix is the suffix for the Redis hash storing relay information.
	RedisKeyRelaysSuffix = "admiral_relays_info"
)
