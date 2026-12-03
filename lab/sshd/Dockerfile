FROM alpine:3.20

RUN apk add --no-cache openssh netcat-openbsd \
 && adduser -D -s /bin/sh lab \
 && echo 'lab:LabPass123!' | chpasswd \
 && ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
