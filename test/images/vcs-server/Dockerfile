# git-daemon and sshd for the VCS egress fixtures in docker-compose.test.yaml - a ~10MB image
# instead of the full artemis one. git-daemon is a separate Alpine package, not part of git.
FROM alpine:3.21
RUN apk add --no-cache git git-daemon openssh
