# Repository model for AI agents

This is a navigation aid, not an authoritative specification. Verify relevant
source and configuration before making changes.

## Repository map

- [test_fps/pom.xml](../test_fps/pom.xml) defines the Java Maven project and
  its dependencies, including the MinIO client.
- [Main.java](../test_fps/src/main/java/com/bosa/testfps/Main.java) is the
  application entry point used by the [Dockerfile](../Dockerfile).
  It reads `config.txt` and `configSec.txt`.
[SepiaSealer.java](../test_fps/src/main/java/com/bosa/testfps/SepiaSealer.java)
reads its RSA signer keys from `configSec.txt`, which is ignored by Git.
  Other Java sources are in [com/bosa/testfps](../test_fps/src/main/java/com/bosa/testfps).
- [test_fps/src/main/react](../test_fps/src/main/react) contains React source;
  [test_fps/static](../test_fps/static) contains static browser assets.
  [test_fps/package.json](../test_fps/package.json) defines the JavaScript
  tooling; verify how assets are generated before changing them.
- [test_fps/files](../test_fps/files) contains document fixtures.
  Treat documents, certificates and signing material as potentially sensitive.
- The [Dockerfile](../Dockerfile) runs the application on Java 17 and
  [.gitlab-ci.yml](../.gitlab-ci.yml) includes shared CI configuration from
  `fts-config-files`.

## Verification and safety

Check the relevant build configuration and tests before choosing a command.
Do not assume that a local test exercises live services. Avoid real signing,
uploads or other state-changing operations without explicit approval and an
agreed test environment. Never put tokens, passwords or document contents in
this model.
