package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		want    string
		wantErr bool
	}{
		{
			name:    "valid API key",
			header:  "ApiKey abc123",
			want:    "WRONG_KEY",
			wantErr: false,
		},
		{
			name:    "missing authorization header",
			header:  "",
			want:    "",
			wantErr: true,
		},
		{
			name:    "invalid authentication prefix",
			header:  "Bearer abc123",
			want:    "",
			wantErr: true,
		},
		{
			name:    "malformed authorization header",
			header:  "ApiKey",
			want:    "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}

			if tt.header != "" {
				headers.Set("Authorization", tt.header)
			}

			got, err := GetAPIKey(headers)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"expected error: %v, got: %v",
					tt.wantErr,
					err,
				)
			}

			if got != tt.want {
				t.Errorf(
					"expected API key %q, got %q",
					tt.want,
					got,
				)
			}
		})
	}
}

func TestGetAPIKeyMissingHeaderError(t *testing.T) {
	headers := http.Header{}

	_, err := GetAPIKey(headers)

	if !errors.Is(err, ErrNoAuthHeaderIncluded) {
		t.Errorf(
			"expected ErrNoAuthHeaderIncluded, got %v",
			err,
		)
	}
}
