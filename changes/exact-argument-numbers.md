### Changed: numbers in tool arguments are kept exactly

Harness hooks digest and encrypt tool arguments with their numbers as the agent
sent them. Before, a number that does not fit a 64-bit float, such as a large
ID, was rounded first. Arguments with a number like `1e309` are now recorded
in full.

`args_digest` stays the same for ordinary arguments: text, whole numbers up to
2^53 and decimals with up to 15 digits. It changes for arguments with larger or longer
numbers that were rounded, a negative zero, or text that is not valid Unicode.
Records of such a call from before and after the upgrade have different digests,
so they no longer match each other. Stored records do not change.
