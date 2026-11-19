package api

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBodyTarget_Valid(t *testing.T) {
	method, re, err := ParseBodyTarget("POST /auth")
	require.NoError(t, err)
	assert.Equal(t, "POST", method)
	require.NotNil(t, re)
	assert.True(t, re.MatchString("/auth"))
	assert.False(t, re.MatchString("/other"))
}

func TestParseBodyTarget_AnyMethod(t *testing.T) {
	method, _, err := ParseBodyTarget("* /login")
	require.NoError(t, err)
	assert.Equal(t, "*", method)
}

func TestParseBodyTarget_Errors(t *testing.T) {
	for _, entry := range []string{"POST", "POST /auth extra", "1POST /auth", "POST ("} {
		_, _, err := ParseBodyTarget(entry)
		require.Error(t, err, entry)
		assert.ErrorIs(t, err, ErrInvalidConfig, entry)
	}
}

func TestValidateSecretBodyTargets(t *testing.T) {
	ok := map[string]Secret{"PW": {ReplaceInBody: []string{"POST /auth", "* /x"}}}
	require.NoError(t, ValidateSecretBodyTargets(ok))

	bad := map[string]Secret{"PW": {ReplaceInBody: []string{"POST"}}}
	err := ValidateSecretBodyTargets(bad)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidConfig)

	// Surfaces through the full network config Validate path too.
	cfg := &NetworkConfig{Secrets: bad}
	assert.ErrorIs(t, cfg.Validate(), ErrInvalidConfig)
}

func TestValidateSecretBodyTargets_MinValueLength(t *testing.T) {
	// A short inline value for a body-replacement secret is rejected (floor is 8).
	short := map[string]Secret{"PW": {Value: "abcdefg", Hosts: []string{"x"}, ReplaceInBody: []string{"POST /auth"}}}
	require.ErrorIs(t, ValidateSecretBodyTargets(short), ErrInvalidConfig)
	require.ErrorIs(t, (&NetworkConfig{Secrets: short}).Validate(), ErrInvalidConfig)

	// A value at the floor is accepted.
	okLen := map[string]Secret{"PW": {Value: "abcdefgh", Hosts: []string{"x"}, ReplaceInBody: []string{"POST /auth"}}}
	require.NoError(t, ValidateSecretBodyTargets(okLen))

	// A short value WITHOUT body replacement is unaffected.
	noBody := map[string]Secret{"PW": {Value: "ab", Hosts: []string{"x"}}}
	require.NoError(t, ValidateSecretBodyTargets(noBody))

	// The floor counts bytes, not characters: 7 characters in 8 bytes pass,
	// 4 characters in 8 bytes pass, 7 ASCII characters do not.
	for value, wantOK := range map[string]bool{"wörd-ab": true, "äöüß": true, "abcdefg": false, "äöü": false} {
		err := ValidateSecretBodyTargets(map[string]Secret{"PW": {Value: value, Hosts: []string{"x"}, ReplaceInBody: []string{"POST /auth"}}})
		if wantOK {
			assert.NoErrorf(t, err, "%q is %d bytes", value, len(value))
		} else {
			assert.ErrorIsf(t, err, ErrInvalidConfig, "%q is %d bytes", value, len(value))
		}
	}
}

// A file-backed body secret is checked at config time when its file can be read
// then, with the same trimming the engine applies; a file that is not there yet
// is left to the engine's check at request time.
func TestValidateSecretBodyTargets_FileBackedValue(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	secret := func(path string, targets ...string) map[string]Secret {
		return map[string]Secret{"PW": {ValueFile: path, Hosts: []string{"x"}, ReplaceInBody: targets}}
	}

	err := ValidateSecretBodyTargets(secret(write("short", "abcdefg\n"), "POST /auth"))
	require.ErrorIs(t, err, ErrInvalidConfig)
	assert.NotContains(t, err.Error(), "abcdefg", "the value itself must not appear in the error")
	require.ErrorIs(t, (&NetworkConfig{Secrets: secret(write("short2", "tiny"), "POST /auth")}).Validate(), ErrInvalidConfig)

	require.NoError(t, ValidateSecretBodyTargets(secret(write("ok", "abcdefgh\n"), "POST /auth")))
	require.NoError(t, ValidateSecretBodyTargets(secret(write("empty", "\n"), "POST /auth")), "an empty file is not a short value")
	require.NoError(t, ValidateSecretBodyTargets(secret(filepath.Join(dir, "missing"), "POST /auth")), "an unreadable file is checked on use")
	require.NoError(t, ValidateSecretBodyTargets(secret(write("nobody", "tiny"))), "no body replacement, no floor")

	// The file wins over an inline value, as it does in the engine.
	both := map[string]Secret{"PW": {Value: "long-enough-inline", ValueFile: write("short3", "tiny"), Hosts: []string{"x"}, ReplaceInBody: []string{"POST /auth"}}}
	require.ErrorIs(t, ValidateSecretBodyTargets(both), ErrInvalidConfig)
}

func TestParseSecretBodyTarget(t *testing.T) {
	name, target, err := ParseSecretBodyTarget("GUESTOO_PW=POST /auth")
	require.NoError(t, err)
	assert.Equal(t, "GUESTOO_PW", name)
	assert.Equal(t, "POST /auth", target)

	for _, spec := range []string{"POST /auth", "=POST /auth", "PW="} {
		_, _, err := ParseSecretBodyTarget(spec)
		require.Error(t, err, spec)
	}
}

func TestErrBodyReplaceSentinelsDistinct(t *testing.T) {
	assert.False(t, errors.Is(ErrBodyReplace, ErrResponseMask))
	assert.False(t, errors.Is(ErrResponseMask, ErrSecretLeak))
}
