# Contributing

Use a topic branch and keep changes scoped to the relevant roadmap stage.
Use English for code, comments, and documentation. Start from the README's
Python 3.12 setup and run `make lint`, `make unit`, and `make check-config`
before opening a pull request.

Edit source network data in `topology/inventory.yml`. Update the schema and
negative fixtures when changing its contract. Generate derived files locally
with `make generate`. Keep those files, captures, secrets, and local runtime
state out of commits. Use synthetic subscriber identifiers and runtime-generated
test passwords when a later stage needs authentication.

Review an upstream source and its integrity metadata before changing a pin.
Update `pyproject.toml` and the fully pinned, hash-checked
`requirements-dev.txt` together when changing Python dependencies. The lock
was generated on Linux for Python 3.12 with the following command.

```sh
uv pip compile pyproject.toml --group dev --python-version 3.12 \
  --generate-hashes --no-header --no-annotate \
  --default-index https://pypi.org/simple -o requirements-dev.txt
```

The MIT license covers original repository code and documentation. Keep
third-party components under their own licenses and preserve their notices.
