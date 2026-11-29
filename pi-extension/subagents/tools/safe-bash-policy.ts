/**
 * Blocklist policy for the `safe_bash` tool.
 *
 * Kept free of any pi import so it can be unit-tested without a host runtime,
 * and so the rule set is reviewable on its own.
 */

/**
 * Patterns blocked by `safe_bash`.
 *
 * IMPORTANT: this is a guard against obvious misadventure, NOT a sandbox. It only
 * inspects the command TEXT, so a script file, `$(...)`, quoting tricks or another
 * tool defeats it. Treat a `safe_bash`-only agent as a speed bump, not as a
 * containment boundary.
 */
/**
 * `rm` needs a target check rather than a regex: the flag/target grammar is
 * regular enough to get exactly right, while the regexes it replaces both missed
 * `rm -rf ~` (a trailing `~` has no word boundary) and falsely blocked
 * `rm -rf ~/project/old-build` (a `\b` after `~/` matched).
 */
function destructiveRmReason(command: string): string | null {
	const DESTRUCTIVE = new Set([
		"",
		"/",
		"/*",
		"~",
		"~/",
		"~/*",
		"$HOME",
		"$HOME/",
		"$HOME/*",
		".",
		"./",
		"..",
		"../",
		"*",
	]);
	for (const segment of command.split(/\|\||&&|;|\||\n/)) {
		const words = segment.trim().split(/\s+/).filter(Boolean);
		const rmIndex = words.findIndex((w) => /(^|\/)rm$/.test(w.replace(/^["']|["']$/g, "")));
		if (rmIndex === -1) continue;
		const rest = words.slice(rmIndex + 1);
		const flags = rest.filter((w) => w.startsWith("-"));
		// Without -r/-R/-f it is an ordinary targeted delete (`rm file.txt`).
		if (!flags.some((f) => /[rRf]/.test(f))) continue;
		for (const raw of rest.filter((w) => !w.startsWith("-"))) {
			const target = raw.replace(/^["']|["']$/g, "").replace(/\/+$/, (m) => (m.length ? "/" : ""));
			const normalized = target.replace(/\/+$/, "");
			if (DESTRUCTIVE.has(target) || DESTRUCTIVE.has(normalized) || DESTRUCTIVE.has(`${normalized}/`)) {
				return `Command blocked by safe_bash: destructive rm target ${JSON.stringify(raw)}`;
			}
		}
	}
	return null;
}

const DANGEROUS_PATTERNS = [
	// Destructive rm whose target is the filesystem root, home, cwd or a glob —
	// the original patterns missed `rm -rf ~` (a trailing `~` has no word
	// boundary, so `\b` never matched it).
	/\bsudo\b|\bdoas\b|\bpkexec\b/,
	/\bmkfs\b/,
	/\bdd\s+if=/,
	/\bdd\s+.*\bof=\/dev\//, // dd of=/dev/sdX
	/:\s*\(\s*\)\s*\{\s*:\|:&\s*\}\s*;:/, // fork bomb
	/>\s*\/dev\/[sh]d[a-z]/,
	/\b(shred|wipefs)\b/, // data destruction
	/\bchmod\s+(-[a-zA-Z]+\s+)?777\s+\//,
	/\bchown\s+(-[a-zA-Z]+\s+)?root/,
	/\bcurl\s.*\|\s*(ba)?sh/,
	/\bwget\s.*\|\s*(ba)?sh/,
	/\b(shutdown|poweroff|halt|reboot)\b/,
	/\bsystemctl\s+(poweroff|reboot|halt)\b/,
	/\binit\s+0\b/,
	/\bkill\s+-9\s+1\b|\bkill\s+-9\s+-1\b/,
	/\bkillall\b/,
	/\bfind\s+\/\s.*-delete\b/, // find / -delete
	/\bgit\s+clean\s+-[a-zA-Z]*[fdx][a-zA-Z]*/, // unrecoverable tree wipe
	/\bhistory\s+-c\b/, // audit-trail destruction
];

/**
 * Return the reason a command is blocked, or null when it is allowed.
 * Exported for tests.
 */
export function dangerReason(command: string): string | null {
	const normalized = command.replace(/\\\r?\n/g, " ");
	const rm = destructiveRmReason(normalized);
	if (rm) return rm;
	for (const pattern of DANGEROUS_PATTERNS) {
		if (pattern.test(normalized)) {
			return `Command blocked by safe_bash: matches dangerous pattern ${pattern}`;
		}
	}
	return null;
}
