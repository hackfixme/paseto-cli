package xtime

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDuration(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		exp    time.Duration
		expErr string
	}{
		{
			name:  "ok/standard_duration",
			input: "1h30m",
			exp:   90 * time.Minute,
		},
		{
			name:  "ok/day",
			input: "1d",
			exp:   24 * time.Hour,
		},
		{
			name:  "ok/fractional_week",
			input: "1.5w",
			exp:   10*24*time.Hour + 12*time.Hour,
		},
		{
			name:  "ok/compound_months_and_years",
			input: "3Y4M5d",
			exp:   3*365*24*time.Hour + 4*30*24*time.Hour + 5*24*time.Hour,
		},
		{
			name:  "ok/negative",
			input: "-1d",
			exp:   -24 * time.Hour,
		},
		{
			name:   "err/invalid_unit",
			input:  "1x",
			expErr: `failed parsing duration "1x"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseDuration(tt.input)

			if tt.expErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.expErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.exp, got)
		})
	}
}
