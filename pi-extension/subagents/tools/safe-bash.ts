/**
 * Safe bash extension for the worker subagent.
 * Wraps the built-in bash tool with dangerous command blocking.
 *
 * Loaded into a child pi process via `--extension` when an agent's `tools`
 * frontmatter lists `safe_bash`. See CUSTOM_TOOL_EXTENSIONS in ../index.ts.
 */
import type { ExtensionAPI } from "@mariozechner/pi-coding-agent";
import { createBashTool } from "@mariozechner/pi-coding-agent";
import { Type } from "@sinclair/typebox";

export { dangerReason } from "./safe-bash-policy.ts";
import { dangerReason } from "./safe-bash-policy.ts";

export default function (pi: ExtensionAPI) {
	const bashTool = createBashTool(process.cwd());

	pi.registerTool({
		name: "safe_bash",
		label: "Safe Bash",
		description:
			"Execute a bash command. Blocks dangerous commands (rm -rf /, sudo, mkfs, etc.).",
		parameters: Type.Object({
			command: Type.String({ description: "Bash command to execute" }),
			timeout: Type.Optional(
				Type.Number({ description: "Timeout in seconds (optional)" }),
			),
		}),
		async execute(toolCallId, params, signal, onUpdate, ctx) {
			const danger = dangerReason(params.command);
			if (danger) {
				throw new Error(danger);
			}
			// ctx MUST be forwarded: pi's bash tool resolves the working directory and
			// session environment from it (`ctx?.cwd || cwd`, core/tools/bash.js).
			// Omitting it ran every safe_bash command in the directory captured by
			// createBashTool() at extension load and skipped the session environment.
			return bashTool.execute(toolCallId, params, signal, onUpdate, ctx);
		},
	});
}
