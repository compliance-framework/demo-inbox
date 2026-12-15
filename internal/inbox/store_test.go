package inbox

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func msg(i int, endpoint string) Message {
	return Message{
		ID:         fmt.Sprintf("id%d", i),
		Endpoint:   endpoint,
		WebhookID:  fmt.Sprintf("msg_%d", i),
		ReceivedAt: time.Unix(int64(i), 0),
	}
}

func ids(ms []Message) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

func TestStoreCapEvictsOldest(t *testing.T) {
	s := NewStore(3)
	for i := 1; i <= 5; i++ {
		s.Add(msg(i, "inbox"))
	}
	if got, want := ids(s.List("")), []string{"id5", "id4", "id3"}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v (newest first, oldest evicted)", got, want)
	}
	if _, ok := s.Get("id1"); ok {
		t.Fatal("evicted message id1 is still reachable")
	}
	// An evicted webhook-id is no longer a duplicate.
	if _, dup := s.Add(msg(2, "inbox")); dup {
		t.Fatal("evicted webhook-id was reported as a duplicate")
	}
	if got, want := ids(s.List("")), []string{"id2", "id5", "id4"}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v", got, want)
	}
}

func TestStoreNewestFirstBeforeFull(t *testing.T) {
	s := NewStore(5)
	if got := s.List(""); len(got) != 0 {
		t.Fatalf("empty store lists %v", got)
	}
	s.Add(msg(1, "inbox"))
	s.Add(msg(2, "inbox"))
	if got, want := ids(s.List("")), []string{"id2", "id1"}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v", got, want)
	}
}

func TestStoreDeduplicatesOnWebhookID(t *testing.T) {
	s := NewStore(5)
	first, dup := s.Add(msg(1, "inbox"))
	if dup || first.Seen != 1 {
		t.Fatalf("first Add: dup=%v seen=%d", dup, first.Seen)
	}
	retry := msg(1, "inbox")
	retry.ID = "other"
	retry.ReceivedAt = time.Unix(100, 0)
	got, dup := s.Add(retry)
	if !dup || got.ID != "id1" || got.Seen != 2 || !got.LastSeenAt.Equal(time.Unix(100, 0)) {
		t.Fatalf("duplicate Add = %+v dup=%v, want id1 seen 2", got, dup)
	}
	if n := len(s.List("")); n != 1 {
		t.Fatalf("duplicate created a second message (%d stored)", n)
	}
	// The key is the webhook-id alone: the same id under another endpoint is a duplicate too.
	if got, dup := s.Add(msg(1, "audit")); !dup || got.ID != "id1" || got.Endpoint != "inbox" {
		t.Fatalf("same webhook-id on another endpoint = %+v dup=%v, want the inbox message", got, dup)
	}
	if n := len(s.List("")); n != 1 {
		t.Fatalf("same webhook-id on another endpoint stored a second message (%d stored)", n)
	}
}

func TestStoreFilterAndEndpoints(t *testing.T) {
	s := NewStore(5)
	s.Add(msg(1, "inbox"))
	s.Add(msg(2, "audit"))
	s.Add(msg(3, "inbox"))
	if got, want := ids(s.List("inbox")), []string{"id3", "id1"}; !slices.Equal(got, want) {
		t.Fatalf("List(inbox) = %v, want %v", got, want)
	}
	if got, want := s.Endpoints(), []string{"audit", "inbox"}; !slices.Equal(got, want) {
		t.Fatalf("Endpoints = %v, want %v", got, want)
	}
}

func TestStoreReturnsCopies(t *testing.T) {
	s := NewStore(2)
	m, _ := s.Add(msg(1, "inbox"))
	m.Seen = 99
	got, _ := s.Get("id1")
	if got.Seen != 1 {
		t.Fatal("caller's copy changed the stored message")
	}
}
