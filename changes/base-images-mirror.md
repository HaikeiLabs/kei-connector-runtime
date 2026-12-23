### Changed: the Dockerfile takes its base images from public.ecr.aws

The Dockerfile now takes the same `golang` and `alpine` images from
`public.ecr.aws/docker/library` instead of Docker Hub. If you build the image
yourself, the build must be able to reach `public.ecr.aws`.
