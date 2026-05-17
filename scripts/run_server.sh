#!/usr/bin/env bash
set -e
echo "Starting LLM Security Gateway..."
cd "$(dirname "$0")/.."
export FLASK_APP=app.main:create_app
export FLASK_ENV=development
python -c "from app.main import create_app; app = create_app(); app.run(debug=False, host='0.0.0.0', port=5000)"
