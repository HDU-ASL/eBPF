package transport

import "crypto/sha256"

func sha(id string, index byte) [32]byte { return sha256.Sum256(append([]byte(id), index)) }
