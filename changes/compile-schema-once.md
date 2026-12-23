### Fixed: policy decisions take less time

kei-proxy compiled its built-in policy bundle schema again on every check of
the bundle, several times per decision. It now compiles the schema once per
process. In our measurements a decision took 6 ms instead of 23 ms with a very
small bundle, and 25 ms instead of 43 ms with one of 66 KB. Every decision
still validates the whole bundle, and the answers are the same.
