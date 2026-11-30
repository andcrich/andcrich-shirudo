// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package shirudo.test;

import com.shirudo.agent.v1.Runner;

/*
 * The agent and the main class of the test's jar. The main class sleeps ten
 * minutes: a JVM to watch and to attach to. The agent changes nothing: it
 * says on stderr which release of the jar it is, the text of the jar's entry
 * "release", and has Runner set the property shirudo hands it.
 */
public final class Idle {
	private Idle() {
	}

	private static void install() throws Exception {
		String release = new String(Idle.class.getResourceAsStream("/release").readAllBytes()).trim();

		System.err.println("idle agent " + release + " installed");
	}

	public static void premain(String options) throws Exception {
		Runner.premain("idle agent", options, Idle::install);
	}

	public static void agentmain(String options) throws Exception {
		Runner.agentmain(options, Idle::install);
	}

	public static void main(String[] args) throws Exception {
		Thread.sleep(600000);
	}
}
