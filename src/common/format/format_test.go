package format

import (
	"testing"
	"time"
)

func TestDuration(t *testing.T) {
	tests := []struct {
		name string
		d    time.Duration
		want string
	}{
		{name: "zero", d: 0, want: "0 seconds"},
		{name: "sub second", d: 500 * time.Millisecond, want: "0 seconds"},
		{name: "one second", d: time.Second, want: "1 second"},
		{name: "forty five seconds", d: 45 * time.Second, want: "45 seconds"},
		{name: "fifty nine seconds", d: 59 * time.Second, want: "59 seconds"},
		{name: "one minute", d: time.Minute, want: "1 minute"},
		{name: "ninety seconds", d: 90 * time.Second, want: "1 minute 30 seconds"},
		{name: "two minutes five seconds", d: 125 * time.Second, want: "2 minutes 5 seconds"},
		{name: "three minutes", d: 3 * time.Minute, want: "3 minutes"},
		{name: "one hour", d: time.Hour, want: "1 hour"},
		{name: "one hour thirty minutes", d: 90 * time.Minute, want: "1 hour 30 minutes"},
		{name: "two hours", d: 2 * time.Hour, want: "2 hours"},
		{name: "hours drop seconds", d: 2*time.Hour + 30*time.Minute + 15*time.Second, want: "2 hours 30 minutes"},
		{name: "one day", d: 24 * time.Hour, want: "1 day"},
		{name: "three days four hours", d: 76 * time.Hour, want: "3 days 4 hours"},
		{name: "two days five hours thirty minutes", d: 53*time.Hour + 30*time.Minute, want: "2 days 5 hours"},
		{name: "six days", d: 6 * 24 * time.Hour, want: "6 days"},
		{name: "one week", d: 7 * 24 * time.Hour, want: "1 week"},
		{name: "one week one day", d: 8 * 24 * time.Hour, want: "1 week 1 day"},
		{name: "one month", d: 30 * 24 * time.Hour, want: "1 month"},
		{name: "two months", d: 61 * 24 * time.Hour, want: "2 months"},
		{name: "one year", d: 365 * 24 * time.Hour, want: "1 year"},
		{name: "one year one month", d: 400 * 24 * time.Hour, want: "1 year 1 month"},
		{name: "negative", d: -90 * time.Second, want: "-1 minute 30 seconds"},
		{name: "negative sub second", d: -500 * time.Millisecond, want: "0 seconds"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Duration(tt.d); got != tt.want {
				t.Errorf("Duration(%v) = %q, want %q", tt.d, got, tt.want)
			}
		})
	}
}

func TestDurationInLanguage(t *testing.T) {
	for _, test := range []struct {
		name string
		lang string
		d    time.Duration
		want string
	}{
		{name: "German compound", lang: "de", d: 2*time.Hour + 5*time.Minute, want: "2 Stunden 5 Minuten"},
		{name: "French singular", lang: "fr", d: time.Second, want: "1 seconde"},
		{name: "Arabic plural and digits", lang: "ar", d: 3 * time.Second, want: "٣ ثوانٍ"},
		{name: "Chinese unit", lang: "zh", d: time.Minute, want: "1 分钟"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := DurationInLanguage(test.d, test.lang); got != test.want {
				t.Errorf("DurationInLanguage(%v, %q) = %q, want %q", test.d, test.lang, got, test.want)
			}
		})
	}
}

func TestFormatTimeInZone(t *testing.T) {
	zone, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	value := time.Date(2026, time.January, 5, 19, 4, 7, 0, time.UTC)
	if got, want := FormatTimeInZone(value, "de", zone), "05.01.2026 14:04:07 EST"; got != want {
		t.Errorf("FormatTimeInZone() = %q, want %q", got, want)
	}
	if got, want := FormatTimeInZone(value, "ar", time.UTC), "٠٥/٠١/٢٠٢٦، ١٩:٠٤:٠٧ UTC"; got != want {
		t.Errorf("Arabic FormatTimeInZone() = %q, want %q", got, want)
	}
}

func TestFormatTimeWithPreferences(t *testing.T) {
	zone := time.UTC
	value := time.Date(2026, time.January, 5, 19, 4, 7, 0, time.UTC)
	got := FormatTimeWithPreferences(value, "en", zone, "MM/DD/YYYY", "12h")
	if want := "01/05/2026 7:04 PM UTC"; got != want {
		t.Errorf("FormatTimeWithPreferences() = %q, want %q", got, want)
	}
}

func TestFormatDateWithPreferences(t *testing.T) {
	value := time.Date(2026, time.January, 5, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		lang       string
		dateFormat string
		want       string
	}{
		{name: "English locale", lang: "en", dateFormat: "auto", want: "01/05/2026"},
		{name: "German locale", lang: "de", dateFormat: "auto", want: "05.01.2026"},
		{name: "account override", lang: "de", dateFormat: "YYYY-MM-DD", want: "2026-01-05"},
		{name: "Arabic digits", lang: "ar", dateFormat: "auto", want: "٠٥/٠١/٢٠٢٦"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := FormatDateWithPreferences(value, test.lang, test.dateFormat); got != test.want {
				t.Errorf("FormatDateWithPreferences() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNumberInLanguage(t *testing.T) {
	for _, test := range []struct {
		lang string
		want string
	}{
		{lang: "en", want: "1,234.5"},
		{lang: "de", want: "1.234,5"},
		{lang: "ar", want: "١٬٢٣٤٫٥"},
	} {
		if got := NumberInLanguage(1234.5, test.lang); got != test.want {
			t.Errorf("NumberInLanguage(1234.5, %q) = %q, want %q", test.lang, got, test.want)
		}
	}
}

func TestYearInLanguageDoesNotGroupDigits(t *testing.T) {
	for _, test := range []struct {
		lang string
		want string
	}{
		{lang: "en", want: "2026"},
		{lang: "ar", want: "٢٠٢٦"},
	} {
		if got := YearInLanguage(2026, test.lang); got != test.want {
			t.Errorf("YearInLanguage(2026, %q) = %q, want %q", test.lang, got, test.want)
		}
	}
}

func TestSize(t *testing.T) {
	const (
		kb = int64(1024)
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
		pb = tb * 1024
	)

	tests := []struct {
		name  string
		bytes int64
		want  string
	}{
		{name: "zero", bytes: 0, want: "0 bytes"},
		{name: "one byte", bytes: 1, want: "1 byte"},
		{name: "two bytes", bytes: 2, want: "2 bytes"},
		{name: "512 bytes", bytes: 512, want: "512 bytes"},
		{name: "1023 bytes", bytes: 1023, want: "1,023 bytes"},
		{name: "one kilobyte", bytes: kb, want: "1 kilobyte"},
		{name: "one and a half kilobytes", bytes: 1536, want: "1.5 kilobytes"},
		{name: "two kilobytes", bytes: 2 * kb, want: "2 kilobytes"},
		{name: "one megabyte", bytes: mb, want: "1 megabyte"},
		{name: "two and a half megabytes", bytes: mb * 5 / 2, want: "2.5 megabytes"},
		{name: "five gigabytes", bytes: 5 * gb, want: "5 gigabytes"},
		{name: "one point two terabytes", bytes: tb*6/5 + 1, want: "1.2 terabytes"},
		{name: "three petabytes", bytes: 3 * pb, want: "3 petabytes"},
		{name: "negative kilobyte", bytes: -kb, want: "-1 kilobyte"},
		{name: "negative bytes", bytes: -512, want: "-512 bytes"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Size(tt.bytes); got != tt.want {
				t.Errorf("Size(%d) = %q, want %q", tt.bytes, got, tt.want)
			}
		})
	}
}

func TestSizeInLanguage(t *testing.T) {
	tests := []struct {
		name  string
		bytes int64
		lang  string
		want  string
	}{
		{name: "English fractional unit", bytes: 1536, lang: "en", want: "1.5 kilobytes"},
		{name: "German decimal and unit", bytes: 1024, lang: "de", want: "1 Kilobyte"},
		{name: "French decimal and plural", bytes: 1536, lang: "fr", want: "1,5 kilo-octets"},
		{name: "Arabic digits and unit", bytes: 1024, lang: "ar", want: "١ كيلوبايت"},
		{name: "Japanese unit", bytes: 1024, lang: "ja", want: "1 キロバイト"},
		{name: "minimum signed value", bytes: -1 << 63, lang: "en", want: "-8,192 petabytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SizeInLanguage(tt.bytes, tt.lang); got != tt.want {
				t.Errorf("SizeInLanguage(%d, %q) = %q, want %q", tt.bytes, tt.lang, got, tt.want)
			}
		})
	}
}

func TestCount(t *testing.T) {
	tests := []struct {
		name string
		n    int64
		want string
	}{
		{name: "zero", n: 0, want: "0"},
		{name: "one", n: 1, want: "1"},
		{name: "999", n: 999, want: "999"},
		{name: "1000", n: 1000, want: "1,000"},
		{name: "12847", n: 12847, want: "12,847"},
		{name: "1234567", n: 1234567, want: "1,234,567"},
		{name: "negative small", n: -42, want: "-42"},
		{name: "negative large", n: -1234567, want: "-1,234,567"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Count(tt.n); got != tt.want {
				t.Errorf("Count(%d) = %q, want %q", tt.n, got, tt.want)
			}
		})
	}
}

func TestCountInLanguage(t *testing.T) {
	for _, tt := range []struct {
		lang string
		want string
	}{
		{lang: "de", want: "1.234.567"},
		{lang: "fr", want: "1\u00a0234\u00a0567"},
		{lang: "ar", want: "١٬٢٣٤٬٥٦٧"},
	} {
		if got := CountInLanguage(1234567, tt.lang); got != tt.want {
			t.Errorf("CountInLanguage(1234567, %q) = %q, want %q", tt.lang, got, tt.want)
		}
	}
	if got, want := CountUint64InLanguage(^uint64(0), "en"), "18,446,744,073,709,551,615"; got != want {
		t.Errorf("CountUint64InLanguage(max, en) = %q, want %q", got, want)
	}
}

func TestTimestamp(t *testing.T) {
	tests := []struct {
		name string
		in   time.Time
		want string
	}{
		{
			name: "documented example",
			in:   time.Date(2026, time.January, 5, 14, 3, 7, 0, time.UTC),
			want: "January 05, 2026 at 14:03:07 UTC",
		},
		{
			name: "double digit day",
			in:   time.Date(2025, time.December, 31, 23, 59, 59, 0, time.UTC),
			want: "December 31, 2025 at 23:59:59 UTC",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Timestamp(tt.in); got != tt.want {
				t.Errorf("Timestamp() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUptime(t *testing.T) {
	tests := []struct {
		name  string
		since time.Duration
		want  string
	}{
		{name: "just started", since: 0, want: "0 seconds"},
		{name: "two minutes", since: 2 * time.Minute, want: "2 minutes"},
		{name: "one hour thirty", since: 90 * time.Minute, want: "1 hour 30 minutes"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now().Add(-tt.since)
			if got := Uptime(start); got != tt.want {
				t.Errorf("Uptime() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCompactUptime(t *testing.T) {
	tests := []struct {
		name string
		age  time.Duration
		want string
	}{
		{name: "zero", age: 0, want: "0s"},
		{name: "under one minute", age: 45 * time.Second, want: "45s"},
		{name: "minutes omit seconds", age: 24*time.Minute + 59*time.Second, want: "24m"},
		{name: "hours include minutes", age: 2*time.Hour + 16*time.Minute, want: "2h 16m"},
		{name: "days include hours and minutes", age: 24*time.Hour + time.Hour + 4*time.Minute, want: "1d 1h 4m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now().Add(-tt.age)
			if got := CompactUptime(start); got != tt.want {
				t.Errorf("CompactUptime() = %q, want %q", got, tt.want)
			}
		})
	}
}
