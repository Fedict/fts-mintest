# AI agent instructions

## Local Java toolchain (Windows)

- Run Maven using the Maven installation under `C:\Users\airli\.maven\`;
  locate its `bin\mvn.cmd` rather than relying on a Maven found on `PATH` or a
  project wrapper.
- Select the JDK required by the project from `C:\Users\airli\.jdks\` and use
  it for Maven.
- Pass `-Dmaven.repo.local=C:\Users\airli\.m2` to every Maven invocation so
  dependencies use the designated local repository.
- If the required installation or JDK is unavailable under these paths, stop
  and ask before falling back to another toolchain.

## Testing and implementation style

- Do not create unit tests in this repository.
- Prefer straightforward, optimistic implementations. Avoid comprehensive
  defensive error handling or elaborate error messages unless needed for
  correctness or explicitly requested; keep failures visible rather than
  silently suppressing them.

## Repository model

- Start with [docs/ai-project-model.md](docs/ai-project-model.md) to locate
  relevant code and configuration. Read only what the task needs; verify model
  facts in the current source and tests instead of scanning the whole repository.
- When a change or investigation establishes a durable architectural fact,
  workflow or constraint, update the relevant model section. Correct stale
  entries, link supporting files, mark uncertainty and avoid duplicate or
  speculative details.
- Never record credentials, tokens, signing material or personal data in the
  model. If it is missing, recreate a concise version from verified evidence.
- Avoid running real signing, uploads or other state-changing external
  operations without explicit approval and an agreed test environment.
