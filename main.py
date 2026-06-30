# Copyright (C) 2026 Maryam Sheikh (Mahid Sheikh) <mahid@standingpad.org>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import argparse
from dataclasses import dataclass
import datetime
import getpass
import hashlib
import itertools
from pathlib import Path
import sys

from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError, HeaderChecksumError, PayloadChecksumError
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

@dataclass(frozen=True)
class Entry:
    title: str | None
    username: str | None
    password_hash: str | None
    url: str | None
    notes: str | None
    created: datetime.datetime | None
    modified: datetime.datetime | None
    path: str

@dataclass(frozen=True)
class EntryGroupSet:
    entries: set[Entry]
    groups: set[str]

@dataclass(frozen=True)
class ComparisionResults:
    main_db_exclusive_entries: set[Entry]
    conflict_db_exclusive_entries: set[Entry]
    main_db_excluisive_groups: list[str]
    conflict_db_exclusive_groups: list[str]

def get_entries_set(kp: PyKeePass) -> EntryGroupSet:
    entries: set[Entry] = set()
    groups: set[str] = set()

    if kp.entries:
        for entry in kp.entries:
            group_path = [str(g) for g in entry.path[:-1] if g is not None]
            entry_title = str(entry.title) if entry.title is not None else ""
            entries.add(get_entry_details(kp, group_path, entry_title))

    if kp.groups:
        for group in kp.groups:
            if not group.is_root_group:
                group_path = "/".join([str(g) for g in group.path if g is not None])
                groups.add(group_path)

    return EntryGroupSet(entries, groups)

def get_entry_details(kp: PyKeePass, group_path: list[str], title: str) -> Entry:
    if kp.entries:
        for entry in kp.entries:
            if (
                entry.title == title
                and [str(g) for g in entry.path[:-1] if g is not None] == group_path
            ):
                return Entry(
                        entry.title,
                        entry.username,
                        hashlib.sha256(entry.password.encode()).hexdigest() if entry.password else None, # Hash password in memory
                        entry.url,
                        entry.notes,
                        entry.ctime,
                        entry.mtime,
                        "/".join(group_path))

    # If we can't find an entry for some
    # reason, we raise an exception since
    # this function is only called when
    # iterating over the entries. It should
    # be impossible for this return statement
    # to occur unless something is seriously wrong.
    raise Exception(f"Could not find {title} in {group_path} (report as bug, this should not happen!)")

def compare_databases(main_db_data: EntryGroupSet, conflict_db_data: EntryGroupSet) -> ComparisionResults:
    return ComparisionResults(
            main_db_data.entries - conflict_db_data.entries,
            conflict_db_data.entries - main_db_data.entries,
            sorted(main_db_data.groups - conflict_db_data.groups),
            sorted(conflict_db_data.groups - main_db_data.groups))

def main():
    parser = argparse.ArgumentParser(
            prog="KeePassXC Conflict Viewer",
            description="View a diff between a database and its sync conflict")
    parser.add_argument("main_database", type=Path, help="Path to main database")
    parser.add_argument("conflict_database", type=Path, help="Path to conflict database (usually created by programs like Syncthing)")
    parser.add_argument("--key-file", type=Path, help="Path to keyfile, if needed")
    parser.add_argument("--read-stdin", action='store_true', help="Read password from stdin")
    args = parser.parse_args()

    # Perform validation because users
    # can make mistakes sometimes
    if not args.main_database.exists() or not args.conflict_database.exists():
        print("Must give two valid databases!")
        return
    elif args.main_database.is_dir() or args.conflict_database.is_dir():
        print("Both databases must be files!")
        return

    if args.key_file:
        if not args.key_file.exists():
            print("Keyfile must be valid!")
            return
        elif args.key_file.is_dir():
            print("Keyfile must be a file!")
            return

    if args.read_stdin:
        password = sys.stdin.read().rstrip()
    else:
        password = getpass.getpass(prompt="Password for both databases: ")
    try:
        # If None, it's assumed there is no keyfile anyway
        key_file_as_str = str(args.key_file) if args.key_file else None
        main_db = PyKeePass(str(args.main_database), password=password, keyfile=key_file_as_str)
        conflict_db = PyKeePass(str(args.conflict_database), password=password, keyfile=key_file_as_str)
    except CredentialsError:
        print("Credentials incorrect, do both databases use the same password and keyfile?")
        return
    except HeaderChecksumError or PayloadChecksumError:
        print("File may be corrupted, please check both files with KeePassXC immediately!")
        return

    main_db_data, conflict_db_data = get_entries_set(main_db), get_entries_set(conflict_db)
    comparision_results = compare_databases(main_db_data, conflict_db_data)

    mv_entry_table = Table(title="Moved Entries (Same Username, Password, and URL)")
    mv_entry_table.add_column(f"Name and Group in Main Database (Name and Group in Conflict Database)", style="green")
    mv_entry_table.add_column(f"Name and Group in Conflict Database ({str(args.conflict_database)})", style="yellow")

    adjusted_entry_table = Table(title="Adjusted Entries (Same Username and URL, Different Password)")
    adjusted_entry_table.add_column(f"Name and Group in Main Database (Name and Group in Conflict Database)", style="green")
    adjusted_entry_table.add_column(f"Name and Group in Conflict Database ({str(args.conflict_database)})", style="yellow")

    ex_entry_table = Table(title="Exclusive Entries in Databases, or Adjusted Entries (Different Username and/or URL)")
    ex_entry_table.add_column(f"Only in Main Database ({str(args.main_database)})", style="green")
    ex_entry_table.add_column(f"Only in Conflict Database ({str(args.conflict_database)})", style="yellow")


    # We use this string a lot, easier
    # to make it a variable and call
    # format on it
    entry_group_format = "[bold]{title}[/bold] [dim]({path})[/dim]"

    mv_entries: set[tuple[Entry, Entry]] = set()
    adjusted_entries: set[tuple[Entry, Entry]] = set()
    mv_main_entries: set[Entry] = set()
    mv_conflict_entries: set[Entry] = set()
    for m_entry in comparision_results.main_db_exclusive_entries:
        if m_entry.username is None:
            continue
        for c_entry in comparision_results.conflict_db_exclusive_entries:
            if c_entry.username is None:
                continue
            if c_entry in mv_conflict_entries:
                continue
            if m_entry.username == c_entry.username and m_entry.url == c_entry.url:
                if m_entry.password_hash == c_entry.password_hash:
                    mv_entries.add((m_entry, c_entry))
                else:
                    adjusted_entries.add((m_entry, c_entry))

                mv_main_entries.add(m_entry)
                mv_conflict_entries.add(c_entry)
                break

    ex_main_entries = comparision_results.main_db_exclusive_entries - mv_main_entries
    ex_conflict_entries = comparision_results.conflict_db_exclusive_entries - mv_conflict_entries

    assert len(mv_main_entries) == len(mv_conflict_entries)

    for me, ce in mv_entries:
        formatted_me = entry_group_format.format(title=me.title, path=(me.path or '')) if me else ""
        formatted_ce = entry_group_format.format(title=ce.title, path=(ce.path or '')) if ce else ""
        mv_entry_table.add_row(formatted_me, formatted_ce)

    for me, ce in adjusted_entries:
        formatted_me = entry_group_format.format(title=me.title, path=(me.path or '')) if me else ""
        formatted_ce = entry_group_format.format(title=ce.title, path=(ce.path or '')) if ce else ""
        adjusted_entry_table.add_row(formatted_me, formatted_ce)

    # Make sure we pad the shorter iterater with None
    for me, ce in itertools.zip_longest(ex_main_entries, ex_conflict_entries, fillvalue=None):
        formatted_me = entry_group_format.format(title=me.title, path=(me.path or '')) if me else ""
        formatted_ce = entry_group_format.format(title=ce.title, path=(ce.path or '')) if ce else ""
        ex_entry_table.add_row(formatted_me, formatted_ce)

    # Groups are easy
    main_groups = "\n".join(comparision_results.main_db_excluisive_groups) or "[dim]None[/dim]"
    conflict_groups = "\n".join(comparision_results.conflict_db_exclusive_groups) or "[dim]None[/dim]"

    panel_main = Panel(main_groups, title=f"Groups only in Main ({args.main_database.name})", border_style="green")
    panel_conflict = Panel(conflict_groups, title=f"Groups only in Conflict ({args.conflict_database.name})", border_style="yellow")

    console = Console()
    console.print(mv_entry_table)
    console.print() # Add padding
    console.print(adjusted_entry_table)
    console.print() # Add padding
    console.print(ex_entry_table)
    console.print() # Add padding
    console.print(Columns([panel_main, panel_conflict], expand=True))

if __name__ == "__main__":
    main()
