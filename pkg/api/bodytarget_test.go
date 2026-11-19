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
