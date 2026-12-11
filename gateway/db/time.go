package db

import (
	"database/sql/driver"
	"time"

	"github.com/cockroachdb/errors"
)

const TimeFormat = "2006-01-02T15:04:05.000Z"

type Time struct {
	time.Time
}

func NewTime(t time.Time) Time {
	return Time{t.UTC().Truncate(time.Millisecond)}
}

func Now() Time {
	return NewTime(time.Now())
}

func (t Time) Value() (driver.Value, error) {
	return t.UTC().Format(TimeFormat), nil
}

func (t *Time) Scan(src any) error {
	switch v := src.(type) {
	case string:
		return t.parse(v)
	case []byte:
		return t.parse(string(v))
	case time.Time:
		*t = NewTime(v)
		return nil
	}
	return errors.Newf("db: cannot scan %T into Time", src)
}

func (t *Time) parse(s string) error {
	parsed, err := time.Parse(TimeFormat, s)
	if err != nil {
		return errors.Wrapf(err, "db: parse time %q", s)
	}
	*t = Time{parsed}
	return nil
}
