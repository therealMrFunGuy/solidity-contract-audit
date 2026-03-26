/**
 * Solidity Contract Audit tool.
 * Pure static analysis -- no external API calls needed.
 * Ports all detection patterns from the Python auditor.
 */

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

enum Severity {
  CRITICAL = 0,
  HIGH = 1,
  MEDIUM = 2,
  LOW = 3,
  INFO = 4,
}

const SEVERITY_LABELS: Record<Severity, string> = {
  [Severity.CRITICAL]: "CRITICAL",
  [Severity.HIGH]: "HIGH",
  [Severity.MEDIUM]: "MEDIUM",
  [Severity.LOW]: "LOW",
  [Severity.INFO]: "INFO",
};

const SEVERITY_EMOJI: Record<Severity, string> = {
  [Severity.CRITICAL]: "☠️",
  [Severity.HIGH]: "✘",
  [Severity.MEDIUM]: "⚠️",
  [Severity.LOW]: "ℹ️",
  [Severity.INFO]: "•",
};

interface Finding {
  severity: Severity;
  title: string;
  lines: number[];
  description: string;
  recommendation: string;
}

interface FunctionBoundary {
  signature: string;
  start: number;
  end: number;
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

function stripComments(source: string): string {
  let s = source.replace(/\/\/.*/g, "");
  s = s.replace(/\/\*[\s\S]*?\*\//g, "");
  return s;
}

function detectSolidityVersion(source: string): string | null {
  const m = source.match(/pragma\s+solidity\s+([^;]+);/);
  return m ? m[1].trim() : null;
}

function getFunctionBoundaries(lines: string[]): FunctionBoundary[] {
  const functions: FunctionBoundary[] = [];
  let braceDepth = 0;
  let currentFunc: string | null = null;
  let funcStart = 0;

  for (let i = 0; i < lines.length; i++) {
    const stripped = lines[i].trim();
    if (/^function\s+\w+/.test(stripped) && currentFunc === null) {
      currentFunc = stripped.split("{")[0].trim();
      funcStart = i + 1; // 1-indexed
      braceDepth = 0;
    }

    if (currentFunc !== null) {
      braceDepth += (stripped.match(/{/g) ?? []).length - (stripped.match(/}/g) ?? []).length;
      if (braceDepth <= 0 && lines.slice(funcStart - 1, i + 1).join("").includes("{")) {
        functions.push({ signature: currentFunc, start: funcStart, end: i + 1 });
        currentFunc = null;
        braceDepth = 0;
      }
    }
  }

  return functions;
}

function getFunctionAtLine(functions: FunctionBoundary[], lineNo: number): string | null {
  for (const f of functions) {
    if (f.start <= lineNo && lineNo <= f.end) {
      const m = f.signature.match(/function\s+(\w+)/);
      return m ? m[1] : f.signature;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Vulnerability Detectors
// ---------------------------------------------------------------------------

function checkFloatingPragma(_source: string, lines: string[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (/pragma\s+solidity\s+[\^~>]/.test(lines[i])) {
      findings.push({
        severity: Severity.LOW,
        title: "Floating Pragma",
        lines: [i + 1],
        description: `Pragma directive uses a floating version specifier: \`${lines[i].trim()}\`. This can lead to contracts being deployed with different compiler versions, potentially introducing inconsistent behavior.`,
        recommendation: "Pin the Solidity version to a specific release, e.g. `pragma solidity 0.8.24;`",
      });
    }
  }
  return findings;
}

function checkReentrancy(_source: string, lines: string[], functions: FunctionBoundary[]): Finding[] {
  const findings: Finding[] = [];

  for (const func of functions) {
    const funcBodyLines = lines.slice(func.start - 1, func.end);

    // Skip if nonReentrant modifier is present
    if (func.signature.includes("nonReentrant")) continue;

    let callLine: number | null = null;
    let stateChangeAfter: number | null = null;

    for (let j = 0; j < funcBodyLines.length; j++) {
      const lineNo = func.start + j;
      const bline = funcBodyLines[j];

      if (callLine === null) {
        if (/\.(call|send|transfer)\s*[({]/.test(bline)) {
          callLine = lineNo;
        }
      } else {
        // State change patterns: storage writes, mapping updates
        if (/\b\w+\s*(\[.*\])?\s*[-+]?=/.test(bline) && !bline.trim().startsWith("//")) {
          if (!/\b(bool|uint|int|address|bytes)\b.*=/.test(bline)) {
            stateChangeAfter = lineNo;
            break;
          }
          // Also catch obvious storage writes like balances[x] = ...
          if (/\w+\[/.test(bline)) {
            stateChangeAfter = lineNo;
            break;
          }
        }
      }
    }

    if (callLine && stateChangeAfter) {
      const funcNameMatch = func.signature.match(/function\s+(\w+)/);
      const fname = funcNameMatch ? funcNameMatch[1] : "unknown";
      findings.push({
        severity: Severity.CRITICAL,
        title: `Reentrancy Vulnerability in \`${fname}()\``,
        lines: [callLine, stateChangeAfter],
        description: `External call on line ${callLine} occurs before state modification on line ${stateChangeAfter}. An attacker can re-enter the function before state is updated, potentially draining funds.`,
        recommendation: "Apply the Checks-Effects-Interactions pattern: update state variables before making external calls. Add a `nonReentrant` modifier (OpenZeppelin ReentrancyGuard).",
      });
    }
  }

  return findings;
}

function checkAccessControl(_source: string, lines: string[], functions: FunctionBoundary[]): Finding[] {
  const findings: Finding[] = [];
  const sensitiveNames = [
    "withdraw", "transfer", "mint", "burn", "destroy", "kill",
    "selfdestruct", "pause", "unpause", "setPaused", "upgrade",
    "setOwner", "setAdmin",
  ];
  const accessModifiers = [
    "onlyOwner", "onlyAdmin", "onlyRole", "onlyMinter",
    "onlyPauser", "onlyGovernance", "auth", "restricted",
  ];

  for (const func of functions) {
    const funcNameMatch = func.signature.match(/function\s+(\w+)/);
    if (!funcNameMatch) continue;
    const funcName = funcNameMatch[1];

    let isSensitive = sensitiveNames.some(
      (s) => funcName.toLowerCase().startsWith(s.toLowerCase()) || funcName.toLowerCase() === s.toLowerCase()
    );

    if (!isSensitive) {
      const funcBody = lines.slice(func.start - 1, func.end).join("\n");
      if (funcBody.includes("selfdestruct") || funcBody.includes("delegatecall")) {
        isSensitive = true;
      }
    }

    if (!isSensitive) continue;

    const hasModifier = accessModifiers.some((mod) => func.signature.includes(mod));
    const funcBodyTop = lines.slice(func.start - 1, Math.min(func.start + 3, func.end)).join("\n");
    const hasSenderCheck = /require\s*\(\s*msg\.sender\s*==/.test(funcBodyTop);

    if (!hasModifier && !hasSenderCheck) {
      const funcBody = lines.slice(func.start - 1, func.end).join("\n");
      const severity =
        funcName === "destroy" || funcName === "kill" || funcBody.includes("selfdestruct")
          ? Severity.CRITICAL
          : Severity.HIGH;

      findings.push({
        severity,
        title: `Missing Access Control on \`${funcName}()\``,
        lines: [func.start],
        description: `The function \`${funcName}()\` performs a sensitive operation but has no access control modifier or \`msg.sender\` check. Any external account can call this function.`,
        recommendation: `Add an \`onlyOwner\` modifier or \`require(msg.sender == owner)\` check to restrict access to \`${funcName}()\`.`,
      });
    }
  }

  return findings;
}

function checkTxOrigin(_source: string, lines: string[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes("tx.origin") && !lines[i].trim().startsWith("//")) {
      findings.push({
        severity: Severity.HIGH,
        title: "Use of `tx.origin` for Authentication",
        lines: [i + 1],
        description: "`tx.origin` returns the original sender of the transaction, not the immediate caller. This is vulnerable to phishing attacks where a malicious contract tricks a user into calling it, inheriting the user's tx.origin.",
        recommendation: "Replace `tx.origin` with `msg.sender` for authentication. `tx.origin` should only be used to check if the caller is an EOA.",
      });
    }
  }
  return findings;
}

function checkUncheckedReturn(_source: string, lines: string[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const stripped = lines[i].trim();
    if (stripped.startsWith("//")) continue;

    if (/\.\s*call\s*[{(]/.test(stripped)) {
      const context = lines.slice(Math.max(0, i - 1), i + 1).join("\n");
      if (!/\(bool\s+\w+/.test(context) && !stripped.includes("require")) {
        findings.push({
          severity: Severity.HIGH,
          title: "Unchecked Low-Level Call Return Value",
          lines: [i + 1],
          description: 'The return value of a low-level `.call()` is not checked. If the call fails silently, the contract continues execution with incorrect state.',
          recommendation: 'Always check the return value: `(bool success, ) = addr.call{...}(""); require(success, "Call failed");`',
        });
      }
    }
  }
  return findings;
}

function checkTimestampDependence(_source: string, lines: string[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const stripped = lines[i].trim();
    if (stripped.startsWith("//")) continue;
    if (stripped.includes("block.timestamp")) {
      if (/(if|require|%|<|>|==|!=).*block\.timestamp|block\.timestamp.*(if|require|%|<|>|==|!=)/.test(stripped)) {
        findings.push({
          severity: Severity.MEDIUM,
          title: "Timestamp Dependence",
          lines: [i + 1],
          description: "`block.timestamp` can be manipulated by miners within ~15 seconds. Using it for critical logic (randomness, time-locks, conditional execution) can be exploited.",
          recommendation: "Avoid using `block.timestamp` for randomness or precise time checks. For randomness, use Chainlink VRF. For time-locks, allow a tolerance window.",
        });
      }
    }
  }
  return findings;
}

function checkDelegatecall(_source: string, lines: string[], functions: FunctionBoundary[]): Finding[] {
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const stripped = lines[i].trim();
    if (stripped.startsWith("//")) continue;
    if (stripped.includes("delegatecall")) {
      const func = getFunctionAtLine(functions, i + 1);
      findings.push({
        severity: Severity.CRITICAL,
        title: `Delegatecall Usage${func ? ` in \`${func}()\`` : ""}`,
        lines: [i + 1],
        description: "`delegatecall` executes code in the context of the calling contract, meaning the called contract can modify storage, send ether, and even selfdestruct. If the target address is user-controlled, this is extremely dangerous.",
        recommendation: "Never use `delegatecall` with untrusted addresses. If using for proxy patterns, ensure the implementation contract is immutable or uses a secure upgrade pattern (UUPS/Transparent Proxy).",
      });
    }
  }
  return findings;
}

function checkIntegerSafety(source: string, lines: string[]): Finding[] {
  const findings: Finding[] = [];
  const version = detectSolidityVersion(source);
  const hasSafeMath = source.includes("SafeMath");

  if (version) {
    const verNums = version.match(/(\d+\.\d+\.\d+)/g);
    if (verNums && verNums.length > 0) {
      const parts = verNums[0].split(".");
      const majorMinor = parseFloat(`${parts[0]}.${parts[1]}`);
      if (majorMinor < 0.8 && !hasSafeMath) {
        findings.push({
          severity: Severity.HIGH,
          title: "No Integer Overflow/Underflow Protection",
          lines: [1],
          description: `Solidity version ${version} does not have built-in overflow checks. No SafeMath library usage detected. Arithmetic operations can silently wrap around, leading to unexpected behavior.`,
          recommendation: "Upgrade to Solidity >=0.8.0 for built-in overflow checks, or use OpenZeppelin's SafeMath library for all arithmetic operations.",
        });
      }
    }
  }

  // Check for unchecked blocks in >=0.8.0
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes("unchecked") && lines[i].includes("{")) {
      findings.push({
        severity: Severity.MEDIUM,
        title: "Unchecked Arithmetic Block",
        lines: [i + 1],
        description: "An `unchecked` block disables Solidity 0.8+'s built-in overflow/underflow protection. While sometimes used for gas optimization, incorrect usage can reintroduce integer overflow vulnerabilities.",
        recommendation: "Ensure all arithmetic in `unchecked` blocks is proven safe. Document why overflow is impossible for each operation.",
      });
    }
  }

  return findings;
}

function checkGasOptimizations(_source: string, lines: string[], functions: FunctionBoundary[]): Finding[] {
  const findings: Finding[] = [];

  // Storage reads in loops
  for (const func of functions) {
    const funcLines = lines.slice(func.start - 1, func.end);
    let inLoop = false;

    for (let j = 0; j < funcLines.length; j++) {
      const stripped = funcLines[j].trim();
      if (/\b(for|while)\s*\(/.test(stripped)) {
        inLoop = true;
      }

      if (inLoop) {
        // Detect storage mapping reads like balances[...], mapping[...]
        if (/\b\w+\s*\[.*\]/.test(stripped) && !stripped.startsWith("//")) {
          if (!/(memory|calldata)\s+\w+/.test(stripped)) {
            const fnameMatch = func.signature.match(/function\s+(\w+)/);
            const fn = fnameMatch ? fnameMatch[1] : "unknown";
            findings.push({
              severity: Severity.LOW,
              title: `Storage Read in Loop in \`${fn}()\``,
              lines: [func.start + j],
              description: "Reading from storage inside a loop is expensive. Each SLOAD costs 2100 gas (cold) or 100 gas (warm). This can make the function prohibitively expensive for large iterations.",
              recommendation: "Cache storage values in memory variables before the loop: `uint256 cached = storageVar;`",
            });
            break; // One finding per function
          }
        }

        if ((stripped.match(/}/g) ?? []).length > (stripped.match(/{/g) ?? []).length) {
          inLoop = false;
        }
      }
    }
  }

  // Public functions that could be external
  for (const func of functions) {
    if (func.signature.includes("public") && func.signature.includes("view")) {
      const fnameMatch = func.signature.match(/function\s+(\w+)/);
      if (fnameMatch) {
        const fname = fnameMatch[1];
        const callPattern = new RegExp(`\\b${fname}\\s*\\(`);
        let internalCalls = 0;
        for (let k = 0; k < lines.length; k++) {
          if (k === func.start - 1) continue;
          if (callPattern.test(lines[k]) && !lines[k].trim().startsWith("//")) {
            internalCalls++;
          }
        }
        if (internalCalls === 0) {
          findings.push({
            severity: Severity.INFO,
            title: `\`${fname}()\` Can Be Declared \`external\``,
            lines: [func.start],
            description: `Function \`${fname}()\` is declared \`public\` but is never called internally. \`external\` functions have lower gas cost for calldata parameters since they don't copy to memory.`,
            recommendation: `Change \`public\` to \`external\` for \`${fname}()\` to save gas.`,
          });
        }
      }
    }
  }

  return findings;
}

function checkMissingEvents(_source: string, lines: string[], functions: FunctionBoundary[]): Finding[] {
  const findings: Finding[] = [];

  const stateChangePatterns = [
    /\b\w+\s*=\s*/,
    /\b\w+\s*\[.*\]\s*[+-]?=/,
    /\bdelete\s+/,
  ];

  for (const func of functions) {
    // Skip view/pure functions
    if (func.signature.includes("view") || func.signature.includes("pure")) continue;
    // Skip constructor
    if (func.signature.trim().startsWith("constructor")) continue;

    const funcBody = lines.slice(func.start - 1, func.end).join("\n");
    const fnameMatch = func.signature.match(/function\s+(\w+)/);
    if (!fnameMatch) continue;
    const fname = fnameMatch[1];

    // Check if function modifies state
    let modifiesState = false;
    for (const pattern of stateChangePatterns) {
      for (const bline of lines.slice(func.start, func.end)) {
        if (pattern.test(bline) && !bline.trim().startsWith("//")) {
          // Filter out local variable declarations
          if (!/\b(uint|int|bool|address|bytes|string|mapping)\d*\s+/.test(bline)) {
            modifiesState = true;
            break;
          }
        }
      }
      if (modifiesState) break;
    }

    if (modifiesState && !funcBody.includes("emit ")) {
      findings.push({
        severity: Severity.MEDIUM,
        title: `Missing Event Emission in \`${fname}()\``,
        lines: [func.start],
        description: `Function \`${fname}()\` modifies contract state but does not emit an event. Events are crucial for off-chain monitoring, indexing (The Graph), and debugging. Without events, state changes are invisible to watchers.`,
        recommendation: `Define and emit an appropriate event in \`${fname}()\`, e.g. \`event ${fname.charAt(0).toUpperCase() + fname.slice(1)}Executed(...); emit ${fname.charAt(0).toUpperCase() + fname.slice(1)}Executed(...);\``,
      });
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// Main audit function
// ---------------------------------------------------------------------------

function runAudit(source: string): Finding[] {
  const lines = source.split("\n");
  const functions = getFunctionBoundaries(lines);

  const findings: Finding[] = [];
  findings.push(...checkFloatingPragma(source, lines));
  findings.push(...checkReentrancy(source, lines, functions));
  findings.push(...checkAccessControl(source, lines, functions));
  findings.push(...checkTxOrigin(source, lines));
  findings.push(...checkUncheckedReturn(source, lines));
  findings.push(...checkTimestampDependence(source, lines));
  findings.push(...checkDelegatecall(source, lines, functions));
  findings.push(...checkIntegerSafety(source, lines));
  findings.push(...checkGasOptimizations(source, lines, functions));
  findings.push(...checkMissingEvents(source, lines, functions));

  // Sort by severity (critical first), then by line number
  findings.sort((a, b) => {
    if (a.severity !== b.severity) return a.severity - b.severity;
    return (a.lines[0] ?? 0) - (b.lines[0] ?? 0);
  });

  return findings;
}

// ---------------------------------------------------------------------------
// Markdown report renderer
// ---------------------------------------------------------------------------

function renderReport(source: string, findings: Finding[]): string {
  const lines = source.split("\n");
  const version = detectSolidityVersion(source) ?? "unknown";
  const loc = lines.filter((l) => l.trim() && !l.trim().startsWith("//")).length;
  const total = lines.length;

  const contracts = [...source.matchAll(/\bcontract\s+(\w+)/g)].map((m) => m[1]);
  const interfaces = [...source.matchAll(/\binterface\s+(\w+)/g)].map((m) => m[1]);
  const libraries = [...source.matchAll(/\blibrary\s+(\w+)/g)].map((m) => m[1]);

  const out: string[] = [];

  // Header
  out.push("# Solidity Contract Audit Report");
  out.push("");

  // File info
  out.push("## Contract Info");
  out.push("");
  out.push("| Property | Value |");
  out.push("|----------|-------|");
  out.push(`| **Solidity Version** | ${version} |`);
  out.push(`| **Lines** | ${total} total, ${loc} code |`);
  if (contracts.length > 0) out.push(`| **Contracts** | ${contracts.join(", ")} |`);
  if (interfaces.length > 0) out.push(`| **Interfaces** | ${interfaces.join(", ")} |`);
  if (libraries.length > 0) out.push(`| **Libraries** | ${libraries.join(", ")} |`);
  out.push("");

  // Findings
  out.push("## Findings");
  out.push("");

  if (findings.length === 0) {
    out.push("**No vulnerabilities detected!**");
    out.push("");
  } else {
    // Group by severity
    const grouped: Record<number, Finding[]> = {};
    for (const f of findings) {
      if (!grouped[f.severity]) grouped[f.severity] = [];
      grouped[f.severity].push(f);
    }

    for (const sev of [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]) {
      const group = grouped[sev];
      if (!group || group.length === 0) continue;

      const label = SEVERITY_LABELS[sev];
      const emoji = SEVERITY_EMOJI[sev];
      out.push(`### ${emoji} ${label} (${group.length} finding${group.length !== 1 ? "s" : ""})`);
      out.push("");

      for (const finding of group) {
        const lineStr = finding.lines.map((l) => `L${l}`).join(", ");
        out.push(`#### ${emoji} ${finding.title}`);
        out.push("");
        out.push(`**Lines:** ${lineStr}`);
        out.push("");
        out.push(finding.description);
        out.push("");
        out.push(`> **Recommendation:** ${finding.recommendation}`);
        out.push("");
      }
    }
  }

  // Summary
  out.push("## Summary");
  out.push("");

  const counts: Record<number, number> = {};
  for (const sev of [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]) {
    counts[sev] = 0;
  }
  for (const f of findings) {
    counts[f.severity]++;
  }

  out.push("| Severity | Count |");
  out.push("|----------|-------|");
  for (const sev of [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]) {
    out.push(`| ${SEVERITY_EMOJI[sev]} ${SEVERITY_LABELS[sev]} | ${counts[sev]} |`);
  }
  out.push(`| **Total** | **${findings.length}** |`);
  out.push("");

  // Risk score
  const weights: Record<number, number> = {
    [Severity.CRITICAL]: 25,
    [Severity.HIGH]: 15,
    [Severity.MEDIUM]: 8,
    [Severity.LOW]: 3,
    [Severity.INFO]: 1,
  };
  let rawScore = 0;
  for (const sev of [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]) {
    rawScore += counts[sev] * weights[sev];
  }
  const riskScore = Math.min(100, rawScore);

  let riskLabel: string;
  if (riskScore >= 70) riskLabel = "CRITICAL RISK";
  else if (riskScore >= 45) riskLabel = "HIGH RISK";
  else if (riskScore >= 25) riskLabel = "MEDIUM RISK";
  else if (riskScore >= 10) riskLabel = "LOW RISK";
  else riskLabel = "MINIMAL RISK";

  out.push(`**Risk Score:** ${riskScore}/100 -- ${riskLabel}`);
  out.push("");

  if (riskScore >= 45) {
    out.push("> **This contract has significant security concerns. A professional audit is strongly recommended before deployment.**");
  } else if (riskScore >= 10) {
    out.push("> Review flagged findings before deployment.");
  } else {
    out.push("> Contract looks relatively safe. Standard best practices apply.");
  }

  return out.join("\n");
}

// ---------------------------------------------------------------------------
// Exported entry point
// ---------------------------------------------------------------------------

export function auditContract(sourceCode: string): string {
  const findings = runAudit(sourceCode);
  return renderReport(sourceCode, findings);
}
