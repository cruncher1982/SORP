package sorp

import (
	"sync"
	"time"
)

// Simple in-memory replay cache (LRU can be added later).
type ReplayCache struct {
	mu sync.Mutex
	m  map[string]time.Time // msg_id -> expiresAt
}

func NewReplayCache() *ReplayCache {
	return &ReplayCache{m: make(map[string]time.Time)}
}

func (r *ReplayCache) Seen(msgID string, expiresAt time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	for k, exp := range r.m {
		if now.After(exp) {
			delete(r.m, k)
		}
	}

	if exp, ok := r.m[msgID]; ok && now.Before(exp) {
		return true
	}
	r.m[msgID] = expiresAt
	return false
}
