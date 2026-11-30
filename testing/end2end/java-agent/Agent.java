// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.e2e;

import com.shirudo.agent.v1.Runner;

/*
 * The Java agent of the end-to-end test: its premain names the jar the
 * JVM loaded it from, which t9105 compares against the sealed one, and
 * sets the property shirudo hands it as "1:<property>=<payload>".
 */
public final class Agent {
	private Agent() {
	}

	public static void premain(String args) throws Exception {
		System.err.println("shirudo-e2e-agent: premain from "
				   + Agent.class.getProtectionDomain()
					   .getCodeSource().getLocation().getPath());
		Runner.premain("shirudo-e2e-agent", args, () -> { });
	}
}
