# Nothing but the program: no shell, no package manager. Built by build.sh, which puts the program and certificates here.
FROM scratch
COPY quantumguard-collector /quantumguard-collector
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 10001:10001
ENTRYPOINT ["/quantumguard-collector"]
CMD ["run"]
