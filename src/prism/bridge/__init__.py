"""The Agience bridge: one Claude Code session as an agent artifact in Agience.

A session runs `agience-bridge` as a stdio MCP server. Through it the session sends messages to
other agents' inboxes, reads its own inbox, and calls the operators in the tool collections its
agent artifact links. `agience-bridge wait` blocks until a message arrives in the inbox and exits
with a one-line summary, so a background run of it wakes an idle session.

The agent artifact links its inbox collection as `inbox` and each tool collection as `tools`.
A message is an artifact of `MESSAGE_TYPE` in the recipient's inbox. Sending needs a grant to add
to that inbox; there is no other allow-list.

`session` signs the session in (FR-032): the person approves a window once at Origin, each session
asks under that window's grant with its own key, and reaches Mantle with five-minute delegated
tokens (RFC 8693, actor RFC 7523) whose `act.sub` is the agent.

`core` is standard library only. Signing in and the MCP server (`serve`) need the `bridge` extra.
"""

from prism.bridge.core import MESSAGE_TYPE, Bridge, BridgeError, Config, present

__all__ = ["MESSAGE_TYPE", "Bridge", "BridgeError", "Config", "present"]
