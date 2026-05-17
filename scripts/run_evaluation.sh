#!/usr/bin/env bash
set -e
echo "Running evaluation and generating tables..."
cd "$(dirname "$0")/.."
python evaluation/generate_tables.py
