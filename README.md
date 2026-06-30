# KeePassXC Conflict Viewer

This is a basic Python utility to view differences
between a KeePassXC database and the various conflict
files created by Syncthing.

It is similar to [KeePassDiff](https://github.com/tomlin7/KeePassDiff),
and in fact borrows much of the core code from it, but
with a couple of differences:

- CLI only, no web server logic
- One password input (it is assumed both databases use the
  same password)
- One keyfile input (it is assumed both databases use the
  same keyfile)
- Show difference between moved entries (same username,
  password, and url), adjusted entries (same username and
  url, different password), and exclusive entries (either
  unique, or different usernames and/or urls for existing
  entries)

Merging is not provided, since it is assumed conflicts
are minor between the two databases.

## Usage

Easiest way to run this script is with `uv`; if you would
rather avoid `uv`, install dependencies with `requirements.txt`
and replace all instances of `uv run` with `python`.

```bash
# Just a password, no keyfile
uv run main.py /path/to/database /path/to/conflict_database

# Password and keyfile
uv run main.py /path/to/database /path/to/conflict_database --keyfile /path/to/keyfile

# Pass password from another tool
pass database_password | uv run main.py /path/to/database /path/to/conflict_database --read-stdin
```

Note that due to limitations in Pykeepass, databases that
use hardware security keys as an extra factor are not supported.

## License

```
Copyright (C) 2026 Maryam Sheikh (Mahid Sheikh) <mahid@standingpad.org>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
```
