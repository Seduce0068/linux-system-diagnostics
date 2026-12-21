---
type: Playbook
title: "AGENTS.md for linux-system-diagnostics"
description: "linux-system-diagnostics 固有の制約・検証手順とグローバル規約との差分。"
tags:
  - agents
  - linux-system-diagnostics
  - rust
generated:
  by: gemini
  at: "2026-12-18T00:30:00+09:00"
---

## プロジェクト概要

Linux のシステム診断・ベースライン比較・ネットワーク監視（`watch`）を行う Rust 製 CLI（`linux-system-diagnostics`）。CPU、ネットワーク、DNS、NTP などの状態を収集し、`baseline.json` と比較する。一部の診断は root 権限または `CAP_NET_RAW` を必要とする。

## グローバル設定との関係

- 共通規約はグローバル `~/.agents/AGENTS.md` を継承する。
- 本ファイルは本プロジェクト固有の差分だけを記述する。グローバルと重複する規約は追加せず、差分がある場合にのみ上書きする。
- 本ファイルとグローバルが矛盾する場合は、本ファイルの記述を優先する。

## プロジェクト固有の制約

- 診断の実行は読み取り専用を基本とし、`save` / `compare` で `baseline.json` を上書きする前に差分を確認する。
- root 権限が必要な診断を、権限のない環境で成功したものとして扱わない。
- ホスト固有の `baseline.json` や秘密情報を公開リポジトリへコミットしない（サンプルは `baseline.example.json` を使用する）。
- `watch` モードの証跡ログ（`net-watch.jsonl`）は状態変化時のみ追記される。生存確認は同ディレクトリの `net-watch.heartbeat` の mtime で行い、常駐手順・切り分けは [RUNBOOK.md](RUNBOOK.md)、ログローテーション雛形は `contrib/systemd/system-diag-watch.logrotate.example` を参照する。
- デフォルトブランチは `main`。CI は `main` ブランチ push / PR に対して `Seduce0068/workflows` の SHA 固定済み再利用可能ワークフロー（`rust-gates.yml` / `secret-gates.yml`）へ委譲する。

## 検証

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

`contrib/adguard-watchdog/` を変更した場合は、あわせて以下を実行する:

```bash
rust-script contrib/adguard-watchdog/test.rs
# 互換用（旧シェル版）: bash contrib/adguard-watchdog/test.sh
```
