package licensing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"
)

// DefaultDeviceSalt is the non-secret application domain salt mixed into local workstation
// device hashes so raw OS machine IDs or hostnames are never transmitted or persisted.
const DefaultDeviceSalt = "whalephp-workstation-v2"

// CurrentDeviceIDHash returns a deterministic, privacy-preserving salted SHA-256 hex digest
// identifying the current workstation. Raw OS machine IDs are never stored or returned.
func CurrentDeviceIDHash(salt string) string {
	if strings.TrimSpace(salt) == "" {
		salt = DefaultDeviceSalt
	}
	rawID := readRawHostMachineID()
	return HashDeviceID(rawID, salt)
}

// CurrentMachineFingerprintSHA256 computes the exact SHA-256 machine fingerprint used by
// native whalephp.so (.whalelic machine_fingerprint_sha256 binding):
// sha256("whalephp-host-v1:" + trimmed_machine_id_or_hostname).
func CurrentMachineFingerprintSHA256() string {
	rawID := readRawHostMachineID()
	if rawID == "" {
		return ""
	}
	h := sha256.Sum256([]byte("whalephp-host-v1:" + rawID))
	return hex.EncodeToString(h[:])
}

func readRawHostMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = "unknown-host"
	}
	return fmt.Sprintf("%s|%s|%s", runtime.GOOS, runtime.GOARCH, host)
}

// ComputeWatermarkMAC authenticates the local SQLite monotonic timestamp watermark so
// editing SQLite rows directly cannot silently roll back clock-rollback protection.
func ComputeWatermarkMAC(deviceIDHash string, watermarkUnix int64) string {
	mac := hmac.New(sha256.New, []byte("whalephp-sqlite-watermark-v2:"+strings.TrimSpace(deviceIDHash)))
	mac.Write([]byte(fmt.Sprintf("%d", watermarkUnix)))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyWatermarkMAC checks a SQLite watermark MAC in constant time.
func VerifyWatermarkMAC(deviceIDHash string, watermarkUnix int64, gotHex string) bool {
	expected := ComputeWatermarkMAC(deviceIDHash, watermarkUnix)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(gotHex))))
}
