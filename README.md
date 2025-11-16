# code_caver

## Description
This script automates the tedious search process for code caves in library files and loaded modules.
It scans memory for empty executable regions and identifies caves with specific protection flags like PAGE_EXECUTE_READ (0x20) or PAGE_EXECUTE_READWRITE (0x40).

## Features

### Core Functionality
- **Automated Code Cave Detection**: Finds contiguous empty memory regions in executable sections
- **Module or Address Range Scanning**: Scan by module name or specify custom address ranges
- **Protection Flag Filtering**: Filter caves by memory protection attributes

### Enhanced Features (New!)
- **Minimum Size Filtering**: Filter caves by minimum byte size (`--min-size`)
- **Export Results**: Save scan results to JSON or CSV format
- **Progress Tracking**: Real-time progress indicators for long scans
- **Statistics Summary**: Detailed summary including total caves found, total size, largest cave, and scan duration
- **Quiet Mode**: Suppress detailed output with `--quiet` flag
- **Custom Protection Filters**: Specify custom protection flags to search for
- **Improved Error Handling**: Better validation and error messages
- **Iterative Scanning**: Memory-efficient scanning algorithm prevents stack overflow on large ranges

## Limitations
This script uses Python3 and Pykd to run within WinDbg. If you are unable to execute it inside WinDbg please consider using an older release; the preview version and the most recent version (10.0.22000.194 x86) are not working!

## Installation

If not already done, place pykd.dll in `C:\Program Files\Windows Kits\10\Debuggers\x86\winext` (the path varies depending on your OS and WinDbg version)

## Usage

### Basic Usage

1) Load Pykd inside WinDbg: `.load pykd`
2) Execute the script using one of these methods:

**Method 1: Scan by module name**
```
!py C:\Users\Admin\Desktop\code_caver.py <MODULE_NAME>
```

**Method 2: Scan by address range**
```
!py C:\Users\Admin\Desktop\code_caver.py <START_ADDRESS> <END_ADDRESS>
```

### Advanced Usage

**Filter caves by minimum size (e.g., 100 bytes or larger)**
```
!py code_caver.py kernel32 --min-size 100
```

**Export results to JSON**
```
!py code_caver.py ntdll --export-json results.json
```

**Export results to CSV**
```
!py code_caver.py kernel32 --export-csv caves.csv
```

**Use custom protection flags (PAGE_EXECUTE_READ and PAGE_EXECUTE_READWRITE only)**
```
!py code_caver.py kernel32 --protection 0x20,0x40
```

**Quiet mode with summary only**
```
!py code_caver.py kernel32 --quiet --min-size 50
```

**Disable progress indicators**
```
!py code_caver.py kernel32 --no-progress
```

**Combine multiple options**
```
!py code_caver.py kernel32 --min-size 100 --export-json results.json --quiet
```

### Command-Line Options

| Option | Description |
|--------|-------------|
| `module_or_start` | Module name or start address (required) |
| `end` | End address (required if start address is used) |
| `--min-size N` | Only report caves of N bytes or larger |
| `--export-json FILE` | Export results to JSON file |
| `--export-csv FILE` | Export results to CSV file |
| `--quiet` | Suppress detailed output, show only summary |
| `--no-progress` | Disable progress indicators |
| `--protection FLAGS` | Custom protection flags (comma-separated hex, e.g., '0x20,0x40') |

### Output Format

The enhanced version provides comprehensive statistics:
- Total number of code caves found
- Total size of all caves (in bytes and KB)
- Largest cave size and location
- Average cave size
- Scan duration

## Protection Flags Reference

| Flag | Value | Description |
|------|-------|-------------|
| PAGE_EXECUTE | 0x10 | Execute access |
| PAGE_EXECUTE_READ | 0x20 | Execute and read access |
| PAGE_EXECUTE_READWRITE | 0x40 | Execute, read, and write access |
| PAGE_EXECUTE_WRITECOPY | 0x80 | Execute, read, and copy-on-write |

## Examples

![code_caver.png](images/code_caver.png)

Newer version:

![code_caver_2.png](images/code_caver_2.png)

## Credits

Thanks to [n3rada](https://github.com/n3rada) for the improved code!

## License

This project is licensed under the GNU General Public License v3.0 - see the LICENSE file for details. 
