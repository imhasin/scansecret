# Development

Install from a clone with the dev extras (this also installs `pytest`):

```bash
git clone https://github.com/imhasin/scansecret.git && cd scansecret
pip install -e '.[dev]'
```

```bash
make test        # pytest
make coverage    # pytest with coverage, fails under 80%
make benchmark   # build the synthetic corpus and score the default profile and narrowing flags
```

The benchmark is described on the [benchmark page](benchmark.md). Its scripts and results live in [`bench/`](https://github.com/imhasin/scansecret/blob/main/bench).

## Building the docs

```bash
pip install -r docs/requirements.txt
mkdocs serve          # preview
mkdocs build --strict # what CI runs
```

The docs workflow deploys to GitHub Pages on pushes to `main`.
