#!/bin/bash
set -e
mkdir -p /tmp/parity
cp /tmp/m14/chk.txt /tmp/parity/chk_run.txt
cp /tmp/m14/chk.txt /tmp/parity/chk_mont.txt
COUNT=$(head -1 /tmp/parity/chk_run.txt)
T=$((COUNT + 1000000))
echo "count=$COUNT  T=$T"
cd /tmp/m14
./run "$T" 0 /tmp/parity/b_run.hex /tmp/parity/chk_run.txt > /tmp/parity/run.log 2>&1
/tmp/parity/mont "$T" 0 /tmp/parity/b_mont.hex /tmp/parity/chk_mont.txt > /tmp/parity/mont.log 2>&1
echo "run : $(cat /tmp/parity/b_run.hex)"
echo "mont: $(cat /tmp/parity/b_mont.hex)"
if cmp -s /tmp/parity/b_run.hex /tmp/parity/b_mont.hex; then
  echo PARITY_OK
else
  echo PARITY_FAIL
fi
