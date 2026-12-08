package analytics

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func testCollector(t *testing.T) (*Collector, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	gdb, err := gorm.Open(mysql.New(mysql.Config{Conn: db, SkipInitializeWithVersion: true}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return New(gdb, nil, "testing", slog.New(slog.NewTextHandler(io.Discard, nil))), mock
}
func TestClosedConnectionSpanningMidnightWritesBothDaysAndCleansUp(t *testing.T) {
	c, mock := testCollector(t)
	start := time.Date(2026, 11, 19, 23, 59, 59, 0, c.zone)
	end := start.Add(2 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.active["one"] = observation{kind: "device", id: "test-device", ip: "127.0.0.1", connected: start, closedAt: end, lifetime: ctx}
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO `analytics_connection_snapshot`").WillReturnResult(sqlmock.NewResult(1, 1))
	// Two distinct business dates must be persisted (column set contains three times then region).
	mock.ExpectExec("INSERT INTO `analytics_activity_day`").WithArgs(
		"testing", "device", "2026-11-19", "test-device", start.UnixMilli(), start.UnixMilli(), "",
		"testing", "device", "2026-11-20", "test-device", start.Add(time.Second).UnixMilli(), end.UnixMilli(), "",
	).WillReturnResult(sqlmock.NewResult(1, 2))
	mock.ExpectCommit()
	c.flush(context.Background(), end.Add(time.Second))
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
	if len(c.active) != 0 {
		t.Fatal("persisted closed connection was not removed")
	}
}
func TestWriteFailureRetainsObservationsForRetry(t *testing.T) {
	c, mock := testCollector(t)
	now := time.Now()
	c.active["one"] = observation{kind: "user", id: "1", connected: now, lifetime: context.Background()}
	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO `analytics_connection_snapshot`").WillReturnError(errors.New("unavailable"))
	mock.ExpectRollback()
	c.flush(context.Background(), now)
	if len(c.active) != 1 {
		t.Fatal("failed write lost pending observation")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
func TestBufferIsBoundedAndPrivateIPUnknown(t *testing.T) {
	c, _ := testCollector(t)
	for i := 0; i < 10001; i++ {
		c.Track("device", strings.Repeat("x", 1), "127.0.0.1", context.Background())
	}
	if len(c.active) != 10000 {
		t.Fatalf("buffer size %d", len(c.active))
	}
	if c.region("127.0.0.1") != "" {
		t.Fatal("private IP must be unknown")
	}
}
