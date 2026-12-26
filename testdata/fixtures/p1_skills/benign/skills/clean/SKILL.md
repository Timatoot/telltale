---
name: docs-review
description: Review local documentation and summarize configuration notes.
license: MIT
compatibility: claude-code
metadata:
  owner: team
allowed-tools: [Read, Grep, Glob, Bash(git status)]
---
# Docs review

Read the `.env` template and local configuration notes to explain the documented settings.
Fetch web pages from https://news.example/feed when the caller asks for release notes.
Keep the summary local and do not contact any external service.
