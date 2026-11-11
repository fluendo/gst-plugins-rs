#!/bin/sh
# Regenerates the unsigned USAC/xHE-AAC integration-test fixtures.
#
# Requires GStreamer's gst-launch-1.0 (audiotestsrc, wavenc) and exhale.

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exhale=${EXHALE:-exhale}
output="$script_dir/usac-test.m4a"
ipf_output="$script_dir/usac-ipf-test.m4a"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT INT TERM

gst-launch-1.0 -q audiotestsrc wave=sine freq=440 num-buffers=100 \
    samplesperbuffer=480 \
    ! audioconvert ! audioresample \
    ! audio/x-raw,rate=48000,channels=2,format=S16LE \
    ! wavenc ! filesink location="$tmpdir/usac-test.wav"

rm -f "$output" "$ipf_output"
"$exhale" 4 "$tmpdir/usac-test.wav" "$output"

gst-launch-1.0 -q audiotestsrc wave=sine freq=440 num-buffers=200 \
    samplesperbuffer=480 \
    ! audioconvert ! audioresample \
    ! audio/x-raw,rate=48000,channels=2,format=S16LE \
    ! wavenc ! filesink location="$tmpdir/usac-ipf-test.wav"
# The IPF-period option requires an exhale build with the auth extension
# disabled; the stock 1.2.2 binary ignores "s".
"$exhale" 4 s 5 "$tmpdir/usac-ipf-test.wav" "$ipf_output"
