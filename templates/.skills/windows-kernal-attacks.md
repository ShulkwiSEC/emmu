# Skill: Windows Kernel Exploitation

## Overview
This skill focuses on identifying, analyzing, and exploiting vulnerabilities in the Windows kernel (ring-0). It is critical for advanced privilege escalation, malware research, and developing reliable proof-of-concept exploits.

## Core Techniques
- **Memory Corruption**: Stack overflow, heap overflow, pool overflow.  
- **Arbitrary Write/Read**: Leveraging bugs to write or read arbitrary kernel memory.  
- **Token Stealing**: Hijacking SYSTEM tokens for privilege escalation.  
- **Use-After-Free (UAF)**: Exploiting dangling pointers in kernel objects.  
- **Race Conditions**: Exploiting timing issues in kernel driver operations.  

## Tools & Resources
- **WinDbg / WinDbg Preview** – Kernel debugger.  
- **KD / CDB** – Command-line kernel debugger.  
- **Process Hacker** – Inspect kernel handles and tokens.  
- **Windows Internals Book Series** – Deep understanding of kernel structures.  
- **Vulnerable Drivers** – For testing (e.g., HackSysExtremeVulnerableDriver).  

## Best Practices
- Always test in virtual machines or isolated lab environments.  
- Document offsets, kernel versions, and mitigation bypasses carefully.  
- Confirm exploit reliability across multiple OS builds.  
- Combine static driver analysis with dynamic debugging for maximum coverage.  

## Example Workflow
1. Identify vulnerable driver and affected Windows version.  
2. Analyze driver with IDA/Ghidra for risky functions.  
3. Set up kernel debugger, attach VM, and reproduce crash.  
4. Exploit memory corruption to achieve SYSTEM privileges.  
5. Validate exploit and clean artifacts.  

## References
- [Windows Internals, 7th Edition](https://docs.microsoft.com/en-us/sysinternals/)  
- [HackSys Extreme Vulnerable Driver](https://github.com/hacksysteam/HackSysExtremeVulnerableDriver)  
- [Windows Kernel Exploitation Techniques](https://www.corelan.be/)  