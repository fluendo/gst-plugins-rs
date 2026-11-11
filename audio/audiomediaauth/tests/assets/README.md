# USAC test fixture

`usac-test.m4a` is an unsigned 1-second, 48 kHz stereo MPEG-D USAC /
xHE-AAC file. It is used by the integration tests; the tests sign the access
units in memory and never commit a signed fixture.

## Provenance

- Audio source: GStreamer `audiotestsrc` sine wave at 440 Hz, 48 kHz stereo,
  16-bit PCM (1 second).
- Encoder: exhale 1.2.2.
- The WAV input was produced with:

  ```sh
  gst-launch-1.0 -q audiotestsrc wave=sine freq=440 num-buffers=100 \
      samplesperbuffer=480 \
      ! audioconvert ! audioresample \
      ! audio/x-raw,rate=48000,channels=2,format=S16LE \
      ! wavenc ! filesink location=usac-test.wav
  ```

- The file contains no material derived from the exhale source code. exhale is
  used only as a fixture generator.

## USAC IPF test fixture

`usac-ipf-test.m4a` is an unsigned 2-second, 48 kHz stereo USAC file with an
IPF period of 10 frames. It contains 94 access units and 10 IPFs, and is used
to exercise IPF-aligned authentication sequences.

- Encoder: exhale 1.2.2, built with the authentication extension disabled.
- The WAV input is the same `audiotestsrc` sine wave as above, with
  `num-buffers=200`.
- Encoded with `exhale 4 s 5 usac-ipf-test.wav usac-ipf-test.m4a`. The `s 5`
  option sets the IPF period to 10 frames; it is only available in the exhale
  branch that adds the IPF-period control.
- The file contains no authentication extension.
- SHA-256 of the committed fixture:
  `2efb809a6f10dc1919d995e8c0ad0bfcadef77ed0a863968f601a9451073d8e2`.

## Regenerating

Run `./generate-usac-fixture.sh` from this directory with `exhale` in `PATH`
(or set `EXHALE` to its path). The script overwrites both fixtures.
