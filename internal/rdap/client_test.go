package rdap

import (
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
