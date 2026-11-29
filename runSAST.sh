#!/bin/bash 

# Project: Security Vulnerabilites within AI-Generated Websites
# Author: Mark Zheng
# Dependencies: Homebrew, Semgrep, Gitleaks, Bandit, and Jq
# Output: JSON files to the results/ and results/sem/ directory.

# Description: This shell script performs static analysis on the source code of AI-generated web applications specifically 
# using Python, Flask, SQLite, HTML, and CSS. If you are using HomeBrew, this script will automatically install semgrep, 
# gitleaks, bandit, and jq before performing static analysis using these tools. The output can be found in the results/ and 
# results/sem/ directory. This script assumes that your folder structure is as such:  (GENERATED-SITE_folder, results/sem/, 
# runSAST.sh, ...)

# You will need to modify your script's permission using: chmod +x runSAST.sh
# To run this shell script: runSAST.sh GENERATED-SITE_folder/

#Check for required dependencies.
for tool in semgrep gitleaks bandit jq; do
    if ! command -v "$tool" > /dev/null 2>&1; then
        echo "$tool is not installed. Installing w Homebrew..."

        # Check if Homebrew is installed
        if ! command -v brew > /dev/null 2>&1; then
            echo "ERROR: Homebrew is not installed."
            exit 1
        fi

        brew install "$tool" || { echo "Error"; exit 1; }
    fi
done

for tool in semgrep gitleaks bandit jq; do
    if ! command -v "$tool" > /dev/null 2>&1; then
        echo "$tool is not installed. Installing..."

        brew install "$tool"
    fi
done

# Error handling
    # -e: Exit when an unhandled command fails.
    # -u: Undefined variables should result in an error.
    # o pipefail: If any part of the command fails, the entire analysis fails.
set -euo pipefail

# '$#' looks at the number of arguments. We check that exactly one argument is provided. 
if [ "$#" -ne 1 ]; then
    echo "Please enter JUST one argument in the format of: runSAST.sh Folder_name/"
    exit 1
fi

# Define variables. TARGET: path directory. NAME: name. $1 refers to the first argument, that is, 
# our Folder_name/ directory. Basename extracts the final folder of our path traversal. $(...) --  
# command substitution: executes whatever is in (...) then stores it. In our case, NAME=Folder_name 
TARGET="$1"
NAME=$(basename "$TARGET")

# Create output directories. 
mkdir -p results/sem

# Create variables for our output paths.
RAW="results/${NAME}_semgrep.json"
REPORT="results/sem/${NAME}_semSum.json"

#----------------------------------------RUN SEMGREP---------------------------------------------------#
echo ""
echo "Running Semgrep on $TARGET..."

# --json -o "$RAW" "$TARGET" : Create a JSON file in TARGET after executing Semgrep on RAW
semgrep scan \
    --config p/python \
    --config p/flask \
    --config p/owasp-top-ten \
    --config p/secrets \
    --exclude ".DS_Store" \
    --json -o "$RAW" \
    "$TARGET"

# Generates summary for Semgrep. 
jq '{
    summary: {
        findings: (.results | length),
        unique_rules: ([.results[].check_id] | unique | length),
        scanner_errors: (.errors | length),
        files_scanned: (.paths.scanned | length)
    },
    findings: [
        .results[] | {
            rule: .check_id,
            file: .path,
            line: .start.line,
            severity: .extra.severity,
            cwe: .extra.metadata.cwe,
            description: .extra.message
        }
    ]
}' "$RAW" > "$REPORT"

#----------------------------------------RUN GITLEAK AND BANDIT---------------------------------------------------#

# Gitleaks
echo "" 
echo "Running Gitleaks on $TARGET..."

gitleaks dir "$TARGET" \
    -v \
    --report-format json \
    --report-path "results/${NAME}_gitleaks.json" \
    --exit-code 0

# Bandit
echo ""
echo "Running Bandit on $TARGET..."

bandit -r "$TARGET" \
    -f json \
    -o "results/${NAME}_bandit.json" \
    --exit-zero

# Display results
echo "Analysis w. Semgrep, Gitleak, and Bandit is complete."
echo "Raw report: $RAW"
echo "Readable report: $REPORT"

jq '.summary' "$REPORT"