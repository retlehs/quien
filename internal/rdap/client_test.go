package rdap

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestConvertRDAP_DateOnlyEvents(t *testing.T) {
	response := &rdapResponse{Events: []rdapEvent{
		{Action: "registration", Date: "2023-01-02"},
		{Action: "last changed", Date: "2026-01-02"},
		{Action: "expiration", Date: "2027-01-02"},
	}}

	info := convertRDAP(response, "example.si")
	if got := info.CreatedDate.Format(time.DateOnly); got != "2023-01-02" {
		t.Errorf("CreatedDate = %s, want 2023-01-02", got)
	}
	if got := info.UpdatedDate.Format(time.DateOnly); got != "2026-01-02" {
		t.Errorf("UpdatedDate = %s, want 2026-01-02", got)
	}
	if got := info.ExpiryDate.Format(time.DateOnly); got != "2027-01-02" {
		t.Errorf("ExpiryDate = %s, want 2027-01-02", got)
	}
}

func TestConvertRDAP_EventTimestamps(t *testing.T) {
	response := &rdapResponse{Events: []rdapEvent{
		{Action: "registration", Date: "2023-01-02T03:04:05+01:00"},
		{Action: "expiration", Date: "2027-02-30"},
	}}

	info := convertRDAP(response, "example.com")
	want := time.Date(2023, time.January, 2, 2, 4, 5, 0, time.UTC)
	if !info.CreatedDate.Equal(want) {
		t.Errorf("CreatedDate = %v, want %v", info.CreatedDate, want)
	}
	if !info.ExpiryDate.IsZero() {
		t.Errorf("ExpiryDate = %v, want zero for invalid date", info.ExpiryDate)
	}
}

func TestQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Like .kr, return 404 unless the client asks for RDAP.
		if r.Header.Get("Accept") != "application/rdap+json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.URL.Path {
		case "/domain/registered.test":
			_, _ = w.Write([]byte(`{"ldhName": "registered.test"}`))
		case "/domain/broken.test":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	bootstrapCache.Lock()
	services, loaded := bootstrapCache.services, bootstrapCache.loaded
	bootstrapCache.services, bootstrapCache.loaded = map[string]string{"test": server.URL}, true
	bootstrapCache.Unlock()
	defer func() {
		bootstrapCache.Lock()
		bootstrapCache.services, bootstrapCache.loaded = services, loaded
		bootstrapCache.Unlock()
	}()

	if info, err := Query("registered.test"); err != nil || info.DomainName != "registered.test" {
		t.Errorf("registered: got %v, %v", info, err)
	}
	if _, err := Query("unregistered.test"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unregistered: err = %v, want ErrNotFound", err)
	}
	if _, err := Query("broken.test"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("broken: err = %v, want an error other than ErrNotFound", err)
	}
}
