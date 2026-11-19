package api

import (
	"errors"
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

	// A file-backed body secret is not length-checked here (value read at runtime;
	// the engine refuses to substitute a too-short one at request time).
	fileBacked := map[string]Secret{"PW": {ValueFile: "/tmp/x", Hosts: []string{"x"}, ReplaceInBody: []string{"POST /auth"}}}
	require.NoError(t, ValidateSecretBodyTargets(fileBacked))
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
