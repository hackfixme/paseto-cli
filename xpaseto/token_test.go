package xpaseto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewToken(t *testing.T) {
	tests := []struct {
		name   string
		claims []Claim
		expErr string
		verify func(*testing.T, *Token)
	}{
		{
			name:   "ok/empty_claims_with_defaults",
			claims: []Claim{},
			verify: func(t *testing.T, tok *Token) {
				iat, err := tok.GetIssuedAt()
				require.NoError(t, err)
				assert.Equal(t, timeNow, iat)

				nbf, err := tok.GetNotBefore()
				require.NoError(t, err)
				assert.Equal(t, timeNow, nbf)

				exp, err := tok.GetExpiration()
				require.NoError(t, err)
				assert.Equal(t, timeNow.Add(defaultExpiration), exp)
			},
		},
		{
			name: "ok/string_claim",
			claims: []Claim{
				ClaimIssuer("test-issuer"),
			},
			verify: func(t *testing.T, tok *Token) {
				iss, err := tok.GetIssuer()
				require.NoError(t, err)
				assert.Equal(t, "test-issuer", iss)
			},
		},
		{
			name: "ok/time_claim",
			claims: []Claim{
				ClaimExpiration(timeNow.Add(2 * time.Hour)),
			},
			verify: func(t *testing.T, tok *Token) {
				exp, err := tok.GetExpiration()
				require.NoError(t, err)
				assert.Equal(t, timeNow.Add(2*time.Hour), exp)
			},
		},
		{
			name: "ok/custom_claim",
			claims: []Claim{
				NewClaim("role", "Role", "admin"),
			},
			verify: func(t *testing.T, tok *Token) {
				var role string
				err := tok.Get("role", &role)
				require.NoError(t, err)
				assert.Equal(t, "admin", role)
			},
		},
		{
			name: "ok/override_defaults",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(-time.Hour)),
				ClaimNotBefore(timeNow.Add(-30 * time.Minute)),
				ClaimExpiration(timeNow.Add(30 * time.Minute)),
			},
			verify: func(t *testing.T, tok *Token) {
				iat, err := tok.GetIssuedAt()
				require.NoError(t, err)
				assert.Equal(t, timeNow.Add(-time.Hour), iat)

				nbf, err := tok.GetNotBefore()
				require.NoError(t, err)
				assert.Equal(t, timeNow.Add(-30*time.Minute), nbf)

				exp, err := tok.GetExpiration()
				require.NoError(t, err)
				assert.Equal(t, timeNow.Add(30*time.Minute), exp)
			},
		},
		{
			name: "err/invalid_claim",
			claims: []Claim{
				NewClaim("invalid", "Invalid", make(chan int)), // channels can't be JSON marshaled
			},
			expErr: "failed creating new token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := NewToken(timeNowFn, tt.claims...)

			if tt.expErr != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expErr)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, tok)
			if tt.verify != nil {
				tt.verify(t, tok)
			}
		})
	}
}

func TestParseToken(t *testing.T) {
	keyTokens := createTestKeyTokens(t)

	tests := []struct {
		name   string
		key    *Key
		token  string
		expErr string
		verify func(*testing.T, *Token)
	}{
		{
			name:   "ok/v4_local_token",
			key:    keyTokens["v4_local"].key,
			token:  keyTokens["v4_local"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "ok/v4_public_token",
			key:    keyTokens["v4_public"].key.Public(),
			token:  keyTokens["v4_public"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "ok/v3_local_token",
			key:    keyTokens["v3_local"].key,
			token:  keyTokens["v3_local"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "ok/v3_public_token",
			key:    keyTokens["v3_public"].key.Public(),
			token:  keyTokens["v3_public"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "ok/v2_local_token",
			key:    keyTokens["v2_local"].key,
			token:  keyTokens["v2_local"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "ok/v2_public_token",
			key:    keyTokens["v2_public"].key.Public(),
			token:  keyTokens["v2_public"].token,
			verify: verifyTestIssuer,
		},
		{
			name:   "err/invalid_token_format",
			key:    keyTokens["v4_local"].key,
			token:  "invalid-token",
			expErr: "failed parsing token",
		},
		{
			name:   "err/key_token_protocol_mismatch",
			key:    keyTokens["v3_local"].key,
			token:  keyTokens["v4_local"].token,
			expErr: ErrKeyTokenProtocolMismatch.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := ParseToken(tt.key, tt.token)

			if tt.expErr != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expErr)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, tok)
			if tt.verify != nil {
				tt.verify(t, tok)
			}
		})
	}
}

func TestTokenValidate(t *testing.T) {
	tolerance := 5 * time.Minute

	tests := []struct {
		name       string
		claims     []Claim
		tolerance  time.Duration
		extraRules []paseto.Rule
		expErr     string
	}{
		{
			name: "ok/valid_token",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(-time.Hour)),
				ClaimNotBefore(timeNow.Add(-30 * time.Minute)),
				ClaimExpiration(timeNow.Add(time.Hour)),
			},
			tolerance: tolerance,
		},
		{
			name: "ok/with_tolerance",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(2 * time.Minute)),
				ClaimNotBefore(timeNow.Add(2 * time.Minute)),
				ClaimExpiration(timeNow.Add(time.Hour)),
			},
			tolerance: tolerance,
		},
		{
			name: "err/future_issued_at",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(time.Hour)),
				ClaimNotBefore(timeNow.Add(time.Hour)),
				ClaimExpiration(timeNow.Add(2 * time.Hour)),
			},
			tolerance: tolerance,
			expErr:    "future Issued At time",
		},
		{
			name: "err/not_before_future",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(-time.Hour)),
				ClaimNotBefore(timeNow.Add(time.Hour)),
				ClaimExpiration(timeNow.Add(2 * time.Hour)),
			},
			tolerance: tolerance,
			expErr:    "not valid yet",
		},
		{
			name: "err/expired",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(-2 * time.Hour)),
				ClaimNotBefore(timeNow.Add(-90 * time.Minute)),
				ClaimExpiration(timeNow.Add(-time.Hour)),
			},
			tolerance: tolerance,
			expErr:    "expired",
		},
		{
			name: "err/time_inconsistency",
			claims: []Claim{
				ClaimIssuedAt(timeNow),
				ClaimNotBefore(timeNow.Add(-time.Hour)),
				ClaimExpiration(timeNow.Add(time.Hour)),
			},
			tolerance: tolerance,
			expErr:    "Issued At time is after Not Before time",
		},
		{
			name: "err/extra_rule_failure",
			claims: []Claim{
				ClaimIssuedAt(timeNow.Add(-time.Hour)),
				ClaimNotBefore(timeNow.Add(-30 * time.Minute)),
				ClaimExpiration(timeNow.Add(time.Hour)),
			},
			tolerance: tolerance,
			extraRules: []paseto.Rule{
				func(_ paseto.Token) error {
					return assert.AnError
				},
			},
			expErr: assert.AnError.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok, err := NewToken(timeNowFn, tt.claims...)
			require.NoError(t, err)

			err = tok.Validate(timeNowFn, tt.tolerance, tt.extraRules...)

			if tt.expErr != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expErr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

//nolint:gosec // Test tokens are not credentials.
func TestTokenProtocol(t *testing.T) {
	tests := []struct {
		name   string
		token  string
		expErr string
		verify func(*testing.T, paseto.Protocol)
	}{
		{
			name:  "ok/v4_local",
			token: "v4.local.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V4Local, p)
			},
		},
		{
			name:  "ok/v4_public",
			token: "v4.public.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V4Public, p)
			},
		},
		{
			name:  "ok/v3_local",
			token: "v3.local.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V3Local, p)
			},
		},
		{
			name:  "ok/v3_public",
			token: "v3.public.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V3Public, p)
			},
		},
		{
			name:  "ok/v2_local",
			token: "v2.local.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V2Local, p)
			},
		},
		{
			name:  "ok/v2_public",
			token: "v2.public.test",
			verify: func(t *testing.T, p paseto.Protocol) {
				assert.Equal(t, paseto.V2Public, p)
			},
		},
		{
			name:   "err/invalid_header",
			token:  "invalid.token",
			expErr: "invalid token header",
		},
		{
			name:   "err/empty_token",
			token:  "",
			expErr: "invalid token header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			protocol, err := TokenProtocol(tt.token)

			if tt.expErr != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.expErr)
				return
			}

			require.NoError(t, err)
			if tt.verify != nil {
				tt.verify(t, protocol)
			}
		})
	}
}

func TestTokenWrite(t *testing.T) {
	tok, tokenErr := NewToken(timeNowFn,
		ClaimIssuer("test-issuer"),
		ClaimSubject("test-subject"),
		NewClaim("role", "", "admin"),
		NewClaim("scope", "", "read"),
		NewClaim("nested", "", map[string]any{"one": 1}),
	)
	require.NoError(t, tokenErr)

	tests := []struct {
		name   string
		token  *Token
		format TokenFormat
		writer io.Writer
		expErr string
		verify func(*testing.T, string)
	}{
		{
			name:   "ok/text_format",
			token:  tok,
			format: TokenFormatText,
			writer: &bytes.Buffer{},
			verify: func(t *testing.T, output string) {
				expOutput := `Issued At:   2025-01-01 00:00:00 +0000 UTC
Not Before:  2025-01-01 00:00:00 +0000 UTC
Expiration:  2025-01-01 01:00:00 +0000 UTC
Issuer:      test-issuer
Subject:     test-subject

Custom Claims
-------------
nested:  {"one":1}
role:    admin
scope:   read
`
				assert.Equal(t, expOutput, output)
			},
		},
		{
			name:   "ok/json_format",
			token:  tok,
			format: TokenFormatJSON,
			writer: &bytes.Buffer{},
			verify: func(t *testing.T, output string) {
				var claims map[string]any
				unmarshalErr := json.Unmarshal([]byte(output), &claims)
				require.NoError(t, unmarshalErr)
				assert.Equal(t, "test-issuer", claims["iss"])
				assert.Equal(t, "test-subject", claims["sub"])
				assert.Equal(t, "admin", claims["role"])
				assert.Equal(t, "read", claims["scope"])
			},
		},
		{
			name:   "err/invalid_format",
			token:  tok,
			format: TokenFormat("invalid"),
			writer: &bytes.Buffer{},
			expErr: "invalid token format",
		},
		{
			name:   "err/write_error_text",
			token:  tok,
			format: TokenFormatText,
			writer: &failingWriter{},
			expErr: "failed writing token data",
		},
		{
			name:   "err/write_error_json",
			token:  tok,
			format: TokenFormatJSON,
			writer: &failingWriter{},
			expErr: "failed writing token data",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf, ok := tt.writer.(*bytes.Buffer)
			if !ok {
				buf = &bytes.Buffer{}
			}

			writeErr := tt.token.Write(tt.writer, tt.format)

			if tt.expErr != "" {
				assert.Error(t, writeErr)
				assert.Contains(t, writeErr.Error(), tt.expErr)
				return
			}

			require.NoError(t, writeErr)
			output := buf.String()
			if tt.verify != nil {
				tt.verify(t, output)
			}
		})
	}
}

// keyTokenPair holds a key and its corresponding encoded token.
type keyTokenPair struct {
	key   *Key
	token string
}

// createTestKeyTokens creates all combinations of keys and tokens for testing.
func createTestKeyTokens(t *testing.T) map[string]keyTokenPair {
	testToken, tokenErr := NewToken(timeNowFn, ClaimIssuer("test"))
	require.NoError(t, tokenErr)

	versions := []paseto.Version{paseto.Version2, paseto.Version3, paseto.Version4}
	purposes := []paseto.Purpose{paseto.Local, paseto.Public}

	result := make(map[string]keyTokenPair)

	for _, ver := range versions {
		for _, purpose := range purposes {
			key, keyErr := NewKey(ver, purpose, nil)
			require.NoError(t, keyErr)

			var token string
			var keyName string

			if purpose == paseto.Local {
				token, keyErr = key.Encrypt(testToken)
				keyName = fmt.Sprintf("%s_local", ver)
			} else {
				token, keyErr = key.Sign(testToken)
				keyName = fmt.Sprintf("%s_public", ver)
			}
			require.NoError(t, keyErr)

			result[keyName] = keyTokenPair{key: key, token: token}
		}
	}

	return result
}

// verifyTestIssuer is a common verification function.
func verifyTestIssuer(t *testing.T, tok *Token) {
	iss, err := tok.GetIssuer()
	require.NoError(t, err)
	assert.Equal(t, "test", iss)
}

// failingWriter always returns an error on Write.
type failingWriter struct{}

func (fw *failingWriter) Write(_ []byte) (n int, err error) {
	return 0, assert.AnError
}
