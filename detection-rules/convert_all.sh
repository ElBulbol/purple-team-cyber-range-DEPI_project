#!/usr/bin/env bash
# Convert every Sigma rule separately (converting the whole folder fails on correlation rules).
# Output goes to ./lucene/<rule>.txt and is also printed.
mkdir -p lucene
for f in *.yml; do
  echo "=== $f"
  sigma convert -t lucene --without-pipeline "$f" 2>/dev/null | grep -v '^Parsing' | grep -v '^$' | tee "lucene/${f%.yml}.txt"
done
