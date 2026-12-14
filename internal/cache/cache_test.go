package cache

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestMemoryGetSetExpire(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(10)
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }

	m.Set(ctx, "a", []byte("1"), time.Minute)
	if v, ok := m.Get(ctx, "a"); !ok || string(v) != "1" {
		t.Fatalf("got %q %v", v, ok)
	}
	now = now.Add(61 * time.Second)
	if _, ok := m.Get(ctx, "a"); ok {
		t.Fatal("expected expiry")
	}
	if m.Len() != 0 {
		t.Fatalf("expired entry not removed, len=%d", m.Len())
	}
}

func TestMemoryZeroTTLNotStored(t *testing.T) {
	m := NewMemory(10)
	m.Set(context.Background(), "a", []byte("1"), 0)
	if m.Len() != 0 {
		t.Fatal("zero TTL must not store")
	}
}

func TestMemoryLRUEviction(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(2)
	m.Set(ctx, "a", []byte("1"), time.Hour)
	m.Set(ctx, "b", []byte("2"), time.Hour)
	m.Get(ctx, "a") // a becomes most recent
	m.Set(ctx, "c", []byte("3"), time.Hour)
	if _, ok := m.Get(ctx, "b"); ok {
		t.Fatal("b should have been evicted")
	}
	if _, ok := m.Get(ctx, "a"); !ok {
		t.Fatal("a should remain")
	}
	if m.Len() != 2 {
		t.Fatalf("len=%d", m.Len())
	}
}

func TestMemoryDeletePurgeSweep(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(10)
	now := time.Unix(0, 0)
	m.now = func() time.Time { return now }
	m.Set(ctx, "a", []byte("1"), time.Second)
	m.Set(ctx, "b", []byte("2"), time.Hour)
	m.Delete(ctx, "b")
	if _, ok := m.Get(ctx, "b"); ok {
		t.Fatal("delete failed")
	}
	now = now.Add(2 * time.Second)
	m.Sweep()
	if m.Len() != 0 {
		t.Fatal("sweep failed")
	}
	m.Set(ctx, "c", []byte("3"), time.Hour)
	m.Purge(ctx)
	if m.Len() != 0 {
		t.Fatal("purge failed")
	}
}

func TestMemoryReturnsCopies(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(10)
	in := []byte("abc")
	m.Set(ctx, "k", in, time.Hour)
	in[0] = 'X'
	out, _ := m.Get(ctx, "k")
	out[1] = 'Y'
	again, _ := m.Get(ctx, "k")
	if string(again) != "abc" {
		t.Fatalf("cache value mutated: %q", again)
	}
}

func TestJSONHelpers(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(10)
	type v struct{ N int }
	SetJSON(ctx, m, "k", v{7}, time.Hour)
	var out v
	if !GetJSON(ctx, m, "k", &out) || out.N != 7 {
		t.Fatalf("got %+v", out)
	}
	if GetJSON(ctx, nil, "k", &out) {
		t.Fatal("nil cache must miss")
	}
}

func TestMemoryConcurrent(t *testing.T) {
	ctx := context.Background()
	m := NewMemory(100)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				k := fmt.Sprintf("k%d", (i*j)%200)
				m.Set(ctx, k, []byte(k), time.Minute)
				m.Get(ctx, k)
				if j%50 == 0 {
					m.Delete(ctx, k)
				}
			}
		}(i)
	}
	wg.Wait()
	if m.Len() > 100 {
		t.Fatalf("exceeded max size: %d", m.Len())
	}
}
