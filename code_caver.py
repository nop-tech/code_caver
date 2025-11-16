# Built-in imports
import sys
import argparse
import json
import csv
from typing import Optional, Tuple, List, Dict
from dataclasses import dataclass, asdict
from datetime import datetime

# Third party libraries
import pykd


# Configuration constants
MEMORY_SCAN_INCREMENT = 0xA  # Increment size for memory scanning
MEMORY_CHUNK_SIZE = 0x100  # Size of memory chunks to read (L100 in dd command)
CAVE_CHECK_DWORDS = 4  # Number of DWORDs to check for cave analysis
BYTES_PER_DWORD = 4  # Bytes per DWORD


PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
    0x100: "PAGE_GUARD",
    0x200: "PAGE_NOCACHE",
    0x400: "PAGE_WRITECOMBINE",
}


# Protection constants indicating executable memory
EXEC_PROTECTION_FLAGS = [
    0x10,  # PAGE_EXECUTE
    0x20,  # PAGE_EXECUTE_READ
    0x40,  # PAGE_EXECUTE_READWRITE
    0x80,  # PAGE_EXECUTE_WRITECOPY
]


@dataclass
class CodeCave:
    """Represents a discovered code cave in memory."""
    address: str
    size: int
    protection: str
    protection_value: int
    end_address: str


class ScanStatistics:
    """Tracks statistics during memory scanning."""
    def __init__(self):
        self.caves: List[CodeCave] = []
        self.total_bytes_scanned = 0
        self.scan_start_time = None
        self.scan_end_time = None

    def add_cave(self, cave: CodeCave):
        """Add a discovered code cave to statistics."""
        self.caves.append(cave)

    def get_total_cave_size(self) -> int:
        """Calculate total size of all discovered caves."""
        return sum(cave.size for cave in self.caves)

    def get_largest_cave(self) -> Optional[CodeCave]:
        """Get the largest code cave found."""
        return max(self.caves, key=lambda c: c.size) if self.caves else None

    def get_scan_duration(self) -> float:
        """Get scan duration in seconds."""
        if self.scan_start_time and self.scan_end_time:
            return (self.scan_end_time - self.scan_start_time).total_seconds()
        return 0.0

    def print_summary(self):
        """Print a summary of scan results."""
        pykd.dprintln("\n" + "="*50)
        pykd.dprintln("            SCAN SUMMARY")
        pykd.dprintln("="*50)
        pykd.dprintln(f"Total code caves found: {len(self.caves)}")
        pykd.dprintln(f"Total cave size: {self.get_total_cave_size()} bytes ({self.get_total_cave_size() / 1024:.2f} KB)")

        largest = self.get_largest_cave()
        if largest:
            pykd.dprintln(f"Largest cave: {largest.size} bytes at 0x{largest.address}")

        if self.caves:
            avg_size = self.get_total_cave_size() / len(self.caves)
            pykd.dprintln(f"Average cave size: {avg_size:.2f} bytes")

        duration = self.get_scan_duration()
        if duration > 0:
            pykd.dprintln(f"Scan duration: {duration:.2f} seconds")
        pykd.dprintln("="*50)

    def export_json(self, filename: str):
        """Export results to JSON file."""
        data = {
            "scan_time": self.scan_start_time.isoformat() if self.scan_start_time else None,
            "duration_seconds": self.get_scan_duration(),
            "total_caves": len(self.caves),
            "total_size": self.get_total_cave_size(),
            "caves": [asdict(cave) for cave in self.caves]
        }
        try:
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            pykd.dprintln(f"[+] Results exported to {filename}")
        except Exception as e:
            pykd.dprintln(f"[!] Failed to export to JSON: {e}")

    def export_csv(self, filename: str):
        """Export results to CSV file."""
        try:
            with open(filename, 'w', newline='') as f:
                if self.caves:
                    writer = csv.DictWriter(f, fieldnames=['address', 'size', 'protection', 'protection_value', 'end_address'])
                    writer.writeheader()
                    for cave in self.caves:
                        writer.writerow(asdict(cave))
            pykd.dprintln(f"[+] Results exported to {filename}")
        except Exception as e:
            pykd.dprintln(f"[!] Failed to export to CSV: {e}")


def print_welcome_message():
    pykd.dprintln(
        """
==================================================
            Code Cave Scanner by nop
==================================================
        -> https://nop-blog.tech/
        -> https://github.com/nop-tech/
        -> https://twitter.com/thenopcode
==================================================
"""
    )


def get_module_range(module_name: str, verbose: bool = True) -> Tuple[Optional[int], Optional[int]]:
    """
    Retrieves the start and end addresses of a given module.

    Args:
        module_name: Name of the module to search for
        verbose: Whether to print status messages

    Returns:
        Tuple of (start_address, end_address) or (None, None) if module not found
    """
    if verbose:
        pykd.dprintln(f"[*] Searching for module '{module_name}' range")

    output = run(f"lm m {module_name}")
    if not output:
        if verbose:
            pykd.dprintln(f"[!] Failed to execute module search command")
        return None, None

    if "start" in output and "end" in output:
        try:
            lines = output.splitlines()
            for line in lines:
                if module_name in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        start, end = int(parts[0], 16), int(parts[1], 16)
                        if verbose:
                            pykd.dprintln(f"|-> From {hex(start)} to {hex(end)}")
                        return start, end
        except (IndexError, ValueError) as e:
            if verbose:
                pykd.dprintln(f"[!] Failed to parse module address range: {e}")
    else:
        if verbose:
            pykd.dprintln(f"[!] Module '{module_name}' not found.")
    return None, None


def run(cmd: str) -> str:
    """Executes a debugger command and returns its output."""
    try:
        return pykd.dbgCommand(cmd)
    except Exception as e:
        pykd.dprintln(f"[!] Error executing '{cmd}': {e}")
        return ""


def analyze_cave(start_addr: str, verbose: bool = True) -> Tuple[int, int]:
    """
    Analyzes a memory region to locate a code cave starting from a given address.

    This function searches for a contiguous empty memory region, or code cave,
    starting from `start_addr`. It iterates through memory in 4-byte increments,
    stopping when non-zero data is detected, and rewinds to the last empty region
    to set the end address of the identified code cave.

    Args:
        start_addr: The starting memory address (hexadecimal string) from which
            to search for a code cave.
        verbose: Whether to print status messages

    Returns:
        Tuple of (end_address, cave_size) in bytes
    """
    counter = 0  # Used to move through the memory region
    empty_pattern = "00000000 00000000 00000000 00000000"

    while True:
        # Read the memory region, moving through it in 4-byte increments
        output = run(f"dd ({start_addr} + {BYTES_PER_DWORD} * 0n{counter}) L{CAVE_CHECK_DWORDS}")
        if not output:
            # Failed to read memory, stop here
            break

        counter += 1

        # Check if memory region contains data
        if empty_pattern not in output:
            # Rewind to the last empty region to set the end address of the code cave
            output = run(f"dd ({start_addr} + {BYTES_PER_DWORD} * 0n{counter - 1}) L{CAVE_CHECK_DWORDS}")
            if output and output.split():
                try:
                    end_address = int(output.split()[0], 16)
                except (ValueError, IndexError):
                    # If we can't parse, use the calculated address
                    start_int = int(start_addr, 16) if isinstance(start_addr, str) else start_addr
                    end_address = start_int + (counter * BYTES_PER_DWORD)
            else:
                # Fallback calculation
                start_int = int(start_addr, 16) if isinstance(start_addr, str) else start_addr
                end_address = start_int + (counter * BYTES_PER_DWORD)
            break

    # Calculate the code cave size using the counter
    code_cave_size = counter * BYTES_PER_DWORD * CAVE_CHECK_DWORDS
    if verbose:
        pykd.dprintln(f"|-> {code_cave_size} bytes")
    return end_address, code_cave_size


def get_protection(addr: str) -> int:
    """
    Retrieves the memory protection level for a specified address.

    This function executes a debugger command to check the memory protection of
    the given address. If successful, it parses the protection flag from the output
    and converts it to an integer. If the command fails or the output cannot be parsed,
    the function returns 0.

    Args:
        addr (str): The memory address to check, given as a hexadecimal string.

    Returns:
        int: The protection level as a hexadecimal integer, or 0 if the protection
        level cannot be determined.
    """
    output = run(f"!vprot {addr}")
    if "Protect:" not in output:
        pykd.dprintln(f"[!] Failed to determine protection for {addr}")
        return 0

    try:
        protection_hex = output.split("Protect:           ")[1].split()[0]
        return int(protection_hex, 16)
    except (IndexError, ValueError) as e:
        pykd.dprintln(f"[!] Error parsing protection for {addr}: {e}")
        return 0


def analyze_memory_chunk(
    output: str,
    stats: ScanStatistics,
    protection_filter: Optional[List[int]] = None,
    min_size: int = 0,
    verbose: bool = True
) -> Optional[int]:
    """
    Analyzes a memory chunk for empty executable regions, identifying potential code caves.

    This function examines the provided memory output for empty regions,
    indicating possible code caves. If an empty, executable region is detected,
    it analyzes the cave and adds it to statistics.

    Args:
        output: The memory content output to analyze, formatted as a string with
            hexadecimal address values.
        stats: Statistics tracker to record discovered caves
        protection_filter: List of protection flags to filter by (default: EXEC_PROTECTION_FLAGS)
        min_size: Minimum cave size in bytes to report
        verbose: Whether to print status messages

    Returns:
        The end address of the last found cave, or None if no cave found
    """
    if protection_filter is None:
        protection_filter = EXEC_PROTECTION_FLAGS

    last_end_address = None
    empty_pattern = "00000000 00000000 00000000 00000000"

    for line in output.splitlines():
        # Check if the region is empty
        if empty_pattern in line:
            parts = line.split()
            if not parts:
                continue

            addr = parts[0]
            protection = get_protection(addr)

            if protection in protection_filter:
                end_address, cave_size = analyze_cave(start_addr=addr, verbose=verbose)

                # Only record if it meets minimum size requirement
                if cave_size >= min_size:
                    cave = CodeCave(
                        address=addr,
                        size=cave_size,
                        protection=PROTECTION_FLAGS.get(protection, "UNKNOWN"),
                        protection_value=protection,
                        end_address=hex(end_address)
                    )
                    stats.add_cave(cave)

                    if verbose:
                        pykd.dprintln(
                            f"\n[+] 0x{addr} - {PROTECTION_FLAGS.get(protection)} ({hex(protection)})"
                        )

                    last_end_address = end_address

    return last_end_address


def scan_memory_range(
    start: int,
    end: int,
    stats: ScanStatistics,
    protection_filter: Optional[List[int]] = None,
    min_size: int = 0,
    verbose: bool = True,
    show_progress: bool = True
) -> None:
    """
    Scans a specified memory range to locate code caves, analyzing memory in chunks.

    This function iterates over a memory address range from `start` to `end` in increments,
    searching for executable memory regions that are empty (code caves). Uses an iterative
    approach to avoid stack overflow issues with large memory ranges.

    Args:
        start: The starting address of the memory range to scan
        end: The ending address of the memory range to scan
        stats: Statistics tracker to record discovered caves
        protection_filter: List of protection flags to filter by (default: EXEC_PROTECTION_FLAGS)
        min_size: Minimum cave size in bytes to report
        verbose: Whether to print detailed status messages
        show_progress: Whether to show progress indicators
    """
    if protection_filter is None:
        protection_filter = EXEC_PROTECTION_FLAGS

    stats.scan_start_time = datetime.now()

    total_range = end - start
    address = start
    progress_interval = max(total_range // 20, 0x1000)  # Show progress every ~5%
    next_progress = start + progress_interval

    while address < end:
        # Show progress indicator
        if show_progress and address >= next_progress:
            percent = ((address - start) / total_range) * 100
            pykd.dprintln(f"[*] Scanning... {percent:.1f}% (0x{address:x})")
            next_progress += progress_interval

        # Read and analyze memory chunk
        output = run(f"dd {hex(address)} L{hex(MEMORY_CHUNK_SIZE)}")
        if output:
            last_end = analyze_memory_chunk(
                output=output,
                stats=stats,
                protection_filter=protection_filter,
                min_size=min_size,
                verbose=verbose
            )

            # If we found a cave, skip past it to avoid re-scanning
            if last_end and last_end > address:
                address = last_end
            else:
                address += MEMORY_SCAN_INCREMENT
        else:
            # Failed to read memory, move to next chunk
            address += MEMORY_SCAN_INCREMENT

    stats.scan_end_time = datetime.now()


def parse_protection_flags(flags_str: str) -> List[int]:
    """
    Parse protection flags from command-line string.

    Args:
        flags_str: Comma-separated list of protection flag hex values (e.g., "0x20,0x40")

    Returns:
        List of integer protection flag values
    """
    try:
        return [int(flag.strip(), 16) for flag in flags_str.split(',')]
    except ValueError as e:
        pykd.dprintln(f"[!] Invalid protection flag format: {e}")
        return EXEC_PROTECTION_FLAGS


def main():
    parser = argparse.ArgumentParser(
        prog="code_caver",
        add_help=True,
        description="Code Cave Scanner for loaded modules/binary - Enhanced Edition",
        epilog="Example: !py code_caver.py kernel32 --min-size 100 --export-json results.json"
    )
    parser.add_argument(
        "module_or_start",
        metavar="module_or_start",
        type=str,
        help="Enter module name or start address",
    )
    parser.add_argument(
        "end",
        metavar="endvalue",
        type=str,
        nargs="?",
        help="End address (if start is specified)",
    )
    parser.add_argument(
        "--min-size",
        type=int,
        default=0,
        help="Minimum code cave size in bytes to report (default: 0)",
    )
    parser.add_argument(
        "--export-json",
        type=str,
        metavar="FILE",
        help="Export results to JSON file",
    )
    parser.add_argument(
        "--export-csv",
        type=str,
        metavar="FILE",
        help="Export results to CSV file",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress detailed output, show only summary",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress indicators",
    )
    parser.add_argument(
        "--protection",
        type=str,
        metavar="FLAGS",
        help="Comma-separated protection flags to scan for (e.g., '0x20,0x40')",
    )

    args = parser.parse_args()

    # Configure verbosity
    verbose = not args.quiet
    show_progress = not args.no_progress

    if verbose:
        print_welcome_message()

    # Parse protection filter if provided
    protection_filter = None
    if args.protection:
        protection_filter = parse_protection_flags(args.protection)
        if verbose:
            pykd.dprintln(f"[*] Using custom protection filter: {[hex(p) for p in protection_filter]}")

    # Determine if input is a module name or address range
    start = end = None
    if args.end is None:
        # If no end address, treat the first argument as a module name
        start, end = get_module_range(args.module_or_start, verbose=verbose)
    else:
        # Else, parse the start and end addresses from arguments
        try:
            start = int(args.module_or_start, 16)
            end = int(args.end, 16)
        except ValueError:
            pykd.dprintln("[!] Invalid address format. Use hexadecimal format (e.g., 0x12345678)")
            sys.exit(1)

    if start is None or end is None:
        pykd.dprintln("[!] Could not determine memory range to scan.")
        sys.exit(1)

    if start >= end:
        pykd.dprintln("[!] Invalid range: start address must be less than end address.")
        sys.exit(1)

    if verbose:
        pykd.dprintln(
            f"[*] Scanning for code caves within address range: {hex(start)} - {hex(end)}"
        )
        if args.min_size > 0:
            pykd.dprintln(f"[*] Minimum cave size filter: {args.min_size} bytes")

    # Initialize statistics tracker
    stats = ScanStatistics()

    # Perform the scan
    scan_memory_range(
        start,
        end,
        stats,
        protection_filter=protection_filter,
        min_size=args.min_size,
        verbose=verbose,
        show_progress=show_progress
    )

    # Print summary
    stats.print_summary()

    # Export results if requested
    if args.export_json:
        stats.export_json(args.export_json)

    if args.export_csv:
        stats.export_csv(args.export_csv)

    if verbose:
        pykd.dprintln("\n[+] Done")


if __name__ == "__main__":
    main()
