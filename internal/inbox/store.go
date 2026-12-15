package inbox

import (
	"slices"
	"sync"
	"time"
)

// Header is one request header kept with a message.
type Header struct {
	Name  string
	Value string
}

// Message is one verified delivery. Store methods return copies, so callers may read them
// without locking; Body and Headers are never modified after Add.
type Message struct {
	ID         string // opaque, random: receipts stay unambiguous across restarts
	Endpoint   string
	WebhookID  string
	ReceivedAt time.Time
	LastSeenAt time.Time
	Seen       int // deliveries with this webhook-id, retries included
	Headers    []Header
	Body       []byte
	Summary    Summary
}

// Store is an in-memory ring buffer of messages, deduplicated on endpoint + webhook-id.
type Store struct {
	mu    sync.RWMutex
	ring  []*Message // len == capacity; nil slots are unused
	next  int        // slot the next new message goes into
	count int
	byID  map[string]*Message
	byKey map[string]*Message // endpoint + "\x00" + webhook-id
}

// NewStore returns a Store holding at most capacity messages (capacity >= 1).
func NewStore(capacity int) *Store {
	return &Store{
		ring:  make([]*Message, capacity),
		byID:  make(map[string]*Message, capacity),
		byKey: make(map[string]*Message, capacity),
	}
}

func dedupeKey(endpoint, webhookID string) string { return endpoint + "\x00" + webhookID }

// Add stores m, evicting the oldest message when full. If a message with the same endpoint
// and webhook-id is already stored, it bumps that message's Seen count instead, and returns
// it with duplicate set.
func (s *Store) Add(m Message) (stored Message, duplicate bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := dedupeKey(m.Endpoint, m.WebhookID)
	if existing, ok := s.byKey[key]; ok {
		existing.Seen++
		existing.LastSeenAt = m.ReceivedAt
		return *existing, true
	}
	if old := s.ring[s.next]; old != nil {
		delete(s.byID, old.ID)
		delete(s.byKey, dedupeKey(old.Endpoint, old.WebhookID))
		s.count--
	}
	m.Seen = 1
	m.LastSeenAt = m.ReceivedAt
	p := &m
	s.ring[s.next] = p
	s.byID[m.ID] = p
	s.byKey[key] = p
	s.next = (s.next + 1) % len(s.ring)
	s.count++
	return m, false
}

// Get returns the message with the given ID.
func (s *Store) Get(id string) (Message, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.byID[id]
	if !ok {
		return Message{}, false
	}
	return *m, true
}

// List returns the stored messages newest first, only those for endpoint unless it is empty.
func (s *Store) List(endpoint string) []Message {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Message, 0, s.count)
	for i := 1; i <= len(s.ring); i++ {
		m := s.ring[(s.next-i+len(s.ring))%len(s.ring)]
		if m == nil {
			break
		}
		if endpoint == "" || m.Endpoint == endpoint {
			out = append(out, *m)
		}
	}
	return out
}

// Endpoints returns the endpoint names of the stored messages, sorted.
func (s *Store) Endpoints() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var names []string
	for _, m := range s.byID {
		if !slices.Contains(names, m.Endpoint) {
			names = append(names, m.Endpoint)
		}
	}
	slices.Sort(names)
	return names
}
