# GStreamer USAC Media Authenticity Plugin

`audiomediaauth` adds media authenticity to raw MPEG-D USAC / xHE-AAC access
units. This MVP is playback-only: it signs and verifies an in-memory stream
between `qtdemux` and a decoder. It does not rewrite `.m4a` files.

```text
filesrc ! qtdemux
  ! audiomediaauthsigner
  ! audiomediaauthverifier
  ! fdkaacdec
  ! audioconvert / audioresample
  ! audio sink
```

## Elements

| Element | Description |
|---------|-------------|
| `audiomediaauthsigner` | Inserts the USAC authentication extension, updates `codec_data`, and optionally generates a C2PA sidecar. |
| `audiomediaauthverifier` | Verifies the media signature and, when present, the C2PA sidecar. |

## Caps

Both elements accept and produce only the raw access units delivered by
`qtdemux` for a USAC stream:

```text
audio/mpeg, mpegversion=(int)4, stream-format=(string)raw, framed=(boolean)true,
codec_data=(buffer)...
```

The signer rewrites the AudioSpecificConfig in `codec_data`, adding an
`ID_USAC_EXT` element for `ID_EXT_ELE_AUTH_INFO` as the first
`UsacDecoderConfig` element. In `fixed-length` mode it inserts a complete
per-AU extension immediately after `usacIndependencyFlag`; in `ipf` mode it
inserts one fragment of the sequence-wide payload per AU. ADTS and standalone
USAC parsing are not supported.

## Signer properties

| Property | Type | Description |
|----------|------|-------------|
| `hash-method` | enum: `sha1`, `sha224`, `sha256`, `sha384`, `sha512` | Hash used by the media signature. Default `sha256`. |
| `sequence-mode` | enum: `ipf`, `fixed-length` | Sequence boundary mode. Default `ipf`. |
| `auth-sequence-length` | uint | Access units per sequence in `fixed-length` mode. Default 30. |
| `auth-id` | uint (0-255) | Authentication identifier. |
| `auth-key-id` | uint (0-517) | Authentication key identifier. |
| `au-counter` | boolean | Insert `authSequenceAUCounter()` for every AU in `fixed-length` mode. Ignored in `ipf` mode. Default true. |
| `timestamp-type` | enum: `none`, `long`, `short`, `tai` | Timestamp signalling in `fixed-length` mode. Ignored in `ipf` mode. |
| `content-uuid` | string | Canonical RFC 9562 UUID; empty disables `authUUID()`. |
| `private-key-path` | string | PEM RSA private key. Empty selects digest-only mode. |
| `public-key-uri` | string | Public key URI, or the certificate chain when C2PA is enabled. |
| `enable-c2pa` | boolean | Generate a C2PA sidecar manifest bound to `authExtConfig()`. |
| `c2pa-manifest-json` | string | Default C2PA manifest definition. |
| `c2pa-manifest-uri-template` | string | Sidecar URI template; `{uuid}` is expanded. |
| `c2pa-manifest-path` | string | Local staging path; `{uuid}` is expanded. |
| `request-c2pa-manifest` | signal | `(String media-type, String uuid) -> Option<glib::Bytes>` manifest override. |

In `ipf` mode the fragmented `authExtension()` carries only `authExtConfig`,
the optional `authUUID`, and `authExtSig`. `numAuthExtMinus1` is encoded as
`escapedValue(4,4,4)`, so a sequence can carry at most 46 authentication
elements. Per-AU counters and timestamps are therefore only emitted in
`fixed-length` mode; use that mode if they are required.

## Verifier properties

| Property | Type | Description |
|----------|------|-------------|
| `fail-on-verification-error` | boolean | Return a flow error when the aggregate result is invalid. |
| `fail-on-c2pa-error` | boolean | Return a flow error when C2PA verification fails. |
| `trust-store-path` | string | PEM file or directory of trusted CAs for C2PA. |
| `public-key-uri` | string | Public key or certificate for non-C2PA RSA streams. |
| `cache-c2pa-manifest` | boolean | Cache sidecars by URI. Default true. |

## Bus messages

The verifier posts one `audiomediaauth-verification-result` and one
`audiomediaauth-c2pa-verification-result` per authentication sequence.

- `audiomediaauth-verification-result.verified` reports the media signature
  only.
- `audiomediaauth-c2pa-verification-result.mediaauth-status` is the aggregate
  result of the media signature and the C2PA record.
- `audiomediaauth-c2pa-verification-result.c2pa-status` reports the C2PA record
  only (`valid`, `c2pa-valid-hash-mismatch`, `c2pa-invalid`, or
  `not-present`).
- `audiomediaauth-c2pa-verification-result.start-pts` and `end-pts` report the
  first and last access-unit PTS of the sequence when PTS is available.

The signer posts `c2pa-manifest-result` after staging a sidecar.

## C2PA binding

When C2PA is enabled, `authProvID` is 0 and `authSourceURI` is the sidecar
manifest URI. The `c2pa.hash.data` assertion binds the serialized
`authExtConfig()` together with its `authExtension()` header fields. The
`authSourceURI` byte range is excluded from that hash. The manifest is staged
using the configured `c2pa-manifest-path`, a `file://` URI path, or the system
temporary directory.

## Scope and limitations

- No ABR signatures, resilience levels, CRC authentication, or additional
  extension-type inclusion/exclusion lists.
- Only the authentication extension described by ISO/IEC 23003-3 7.19 is
  emitted and parsed.
- In the default `ipf` mode, each authentication sequence spans one IPF and
  its `authExtension()` payload is fragmented across the sequence with
  explicit fragment lengths. The signer requires the input to start on an IPF
  and `ID_EXT_ELE_AUDIOPREROLL` to be the first decoder element; otherwise use
  `sequence-mode=fixed-length`.
- `fixed-length` mode keeps the previous unfragmented layout, with one complete
  `authExtension()` per AU and `auth-sequence-length` AUs per sequence.
- Authentication extensions must carry no extension configuration payload and
  must use explicit payload lengths. Default-length auth configurations are
  rejected.
- Partial RSA signatures are carried as multiple 32-byte `authExtSig()`
  elements in the final part of the sequence.
- Streams whose configuration declares `ID_EXT_ELE_FILL` or
  `ID_CONFIG_EXT_FILL` are rejected with a clear error. Zeroing fill bits
  requires a full `UsacFrame()`/`UsacConfigExtension()` walker; rejecting the
  stream is preferable to signing or accepting a hash that differs from the
  one required by ISO/IEC 23003-3 7.19.4.3. The exhale-generated fixture
  declares neither element.
- CPE configurations with a non-zero `stereoConfigIndex` are rejected; their
  MPS configuration is outside this MVP.
- Signed `.m4a` output and MP4 remuxing are out of scope.

## Testing

### Environment

Set the paths for your GStreamer build (adjust `GSTREAMER_BUILD` if needed),
then build the plugin. Run this block in the **same shell** as the pipelines
below; otherwise `gst-launch` reports `no element "filesrc"` and similar
errors.

```sh
export GSTREAMER_BUILD=<>
export PKG_CONFIG_PATH="$GSTREAMER_BUILD/meson-uninstalled"
export LD_LIBRARY_PATH="$GSTREAMER_BUILD/subprojects/gstreamer/gst:$GSTREAMER_BUILD/subprojects/gstreamer/libs/gst/base"
export GST_PLUGIN_SCANNER="$GSTREAMER_BUILD/subprojects/gstreamer/libs/gst/helpers/gst-plugin-scanner"
export GST_PLUGIN_SYSTEM_PATH_1_0=/usr/lib/x86_64-linux-gnu/gstreamer-1.0
export GST_PLUGIN_PATH="$PWD/target/debug:$GSTREAMER_BUILD/subprojects/gst-plugins-bad/ext/fdkaac"
export GSTLAUNCH="$GSTREAMER_BUILD/subprojects/gstreamer/tools/gst-launch-1.0"

cargo build -p gst-plugin-audiomediaauth

# Check that the core plugins and the new element are visible:
"$GSTREAMER_BUILD/subprojects/gstreamer/tools/gst-inspect-1.0" \
  filesrc qtdemux fakesink audiomediaauthsigner >/dev/null
```

Run the automated tests:

```sh
cargo test -p gst-plugin-audiomediaauth --lib
cargo test -p gst-plugin-audiomediaauth --test usac
```

The integration tests use two unsigned fixtures generated with `audiotestsrc`
and exhale:

- `tests/assets/usac-test.m4a`: 1 second, one IPF.
- `tests/assets/usac-ipf-test.m4a`: 2 seconds, IPF period 10 frames.

The integration tests require `qtdemux`; they skip if it is unavailable.
Decode coverage is enabled when `fdkaacdec` is available and skipped
otherwise. Both fixtures can be regenerated with
`tests/assets/generate-usac-fixture.sh`.

### Test keys and certificates

Create one RSA leaf key and a CA-signed certificate chain. The
`authorityKeyIdentifier` extension is required for C2PA chain validation.

```sh
CERTS=/tmp/opencode/usac-manual-certs
rm -rf "$CERTS"
mkdir -p "$CERTS/trust"

# CA
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$CERTS/ca.key" -out "$CERTS/ca.pem" -days 3650 \
  -subj "/C=US/O=GStreamer Test CA/CN=test-ca.example.com" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "authorityKeyIdentifier=keyid:always"

# Leaf key and CSR
openssl req -newkey rsa:2048 -nodes \
  -keyout "$CERTS/signer.key" -out "$CERTS/signer.csr" \
  -subj "/C=US/O=GStreamer Test Signer/CN=test-signer.example.com"

cat > "$CERTS/signer.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=emailProtection
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

openssl x509 -req -in "$CERTS/signer.csr" \
  -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca.key" -CAcreateserial \
  -out "$CERTS/signer.pem" -days 3650 -extfile "$CERTS/signer.ext"

cat "$CERTS/signer.pem" "$CERTS/ca.pem" > "$CERTS/chain.pem"
cp "$CERTS/ca.pem" "$CERTS/trust/"
openssl x509 -in "$CERTS/signer.pem" -pubkey -noout > "$CERTS/signer.pub.pem"
```

### RSA IPF pipeline

The 2-second fixture contains 10 IPFs. Expect 10 valid verification results
with `signature-size=256` and increasing `start-pts`/`end-pts`:

```sh
"$GSTLAUNCH" -m \
  filesrc location=audio/audiomediaauth/tests/assets/usac-ipf-test.m4a \
  ! qtdemux \
  ! audiomediaauthsigner sequence-mode=ipf \
    private-key-path="$CERTS/signer.key" \
    public-key-uri="$CERTS/signer.pub.pem" \
  ! audiomediaauthverifier public-key-uri="$CERTS/signer.pub.pem" \
  ! fdkaacdec ! fakesink sync=false
```

### RSA fixed-length pipeline

Use the 1-second fixture and a sequence length of 10 AUs. Expect 5 valid
sequences; this mode also emits the configured AU counters and timestamps:

```sh
"$GSTLAUNCH" -m \
  filesrc location=audio/audiomediaauth/tests/assets/usac-test.m4a \
  ! qtdemux \
  ! audiomediaauthsigner sequence-mode=fixed-length auth-sequence-length=10 \
    private-key-path="$CERTS/signer.key" \
    public-key-uri="$CERTS/signer.pub.pem" \
  ! audiomediaauthverifier public-key-uri="$CERTS/signer.pub.pem" \
  ! fakesink sync=false
```

### C2PA IPF pipeline

This binds the authentication configuration to a C2PA sidecar and verifies
the certificate chain against the test CA. Expect 10 valid results with
`c2pa-status=valid` and `certificate-status=Verified`:

```sh
"$GSTLAUNCH" -m \
  filesrc location=audio/audiomediaauth/tests/assets/usac-ipf-test.m4a \
  ! qtdemux \
  ! audiomediaauthsigner sequence-mode=ipf enable-c2pa=true \
    content-uuid=00112233-4455-6677-8899-aabbccddeeff \
    private-key-path="$CERTS/signer.key" \
    public-key-uri="$CERTS/chain.pem" \
    c2pa-manifest-uri-template="file://$CERTS/manifest-{uuid}.c2pa" \
    c2pa-manifest-path="$CERTS/manifest-{uuid}.c2pa" \
  ! audiomediaauthverifier trust-store-path="$CERTS/trust" \
  ! fdkaacdec ! fakesink sync=false
```

The sidecar is staged at
`$CERTS/manifest-00112233-4455-6677-8899-aabbccddeeff.c2pa`.
