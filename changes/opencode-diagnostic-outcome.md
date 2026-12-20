### Fixed: report OpenCode tool completion outcomes

OpenCode V2 diagnostic logs now distinguish successful tool completions from execution errors using only the hook's bounded status. Older callbacks without that status remain `unknown`.
