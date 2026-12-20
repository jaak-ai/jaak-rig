FROM scratch
COPY agent-demo /app/agent-demo
COPY agent-once /app/agent-once
COPY profiles/ /app/profiles/
COPY fixtures/ /input/
USER 65532:65532
ENTRYPOINT ["/app/agent-once", "/app/agent-demo", "/app/profiles", "/input", "/out"]
