#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# .github/scripts/check-coccinelle.sh -- run the semantic patches in
# testing/coccinelle over the C the project writes and fail on any match:
# each one describes a pattern the tree is kept free of, and reports
# file:line: message where it finds the pattern again.
#
#   .github/scripts/check-coccinelle.sh [<rule>...]
#
# Rule names select individual semantic patches.

set -eu

cd "$(git rev-parse --show-toplevel)"
exec make coccinelle COCCI_RULES="$*"
