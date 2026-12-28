### Fixed: a failed model profile lookup is no longer reported as "no profile"

When the control plane could not be reached or answered with an error,
`GET /v1/model-config` answered `no_profile` and `GET /v1/models` answered
`404 model_not_assigned`, as if no model profile were assigned. Both now answer
`502 model_profiles_unavailable`, the error `GET /v1/model-profiles` already
gives, so a harness can try again. The answers for an agent without a profile
are unchanged.
