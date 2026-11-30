// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package com.shirudo.agent.v1;

/*
 * Runs a Java agent of Shirudo-Agent-Version 1 from its premain and its
 * agentmain. shirudo hands the agent the options "1:<key>=<value>": the
 * system property to set once the agent is installed, which tells shirudo
 * that the agent runs in this JVM and from which upatch.
 *
 * Every agent compiles this source into its jar. Agent jars share one class
 * path, so a JVM takes the class from the first of them it loads: the
 * package carries the version, and a jar of a later one brings its own.
 */
public final class Runner {
	public static final int VERSION = 1;

	private static final String PREFIX = VERSION + ":";

	/* What the agent installs in the JVM. */
	public interface Install {
		void run() throws Exception;
	}

	private Runner() {
	}

	/*
	 * The key and the value the options name, or null for options that are
	 * null, as those of a -javaagent written by hand.
	 */
	private static String[] property(String options) {
		if (options == null)
			return null;

		int sep = options.indexOf('=');

		if (!options.startsWith(PREFIX) || sep <= PREFIX.length())
			throw new IllegalArgumentException("options are not of Shirudo-Agent-Version "
							   + VERSION + ": " + options);
		return new String[] { options.substring(PREFIX.length(), sep), options.substring(sep + 1) };
	}

	private static void installed(String[] property) {
		if (property != null)
			System.setProperty(property[0], property[1]);
	}

	/*
	 * For the agent's premain. Options of another version install nothing:
	 * the JVM starts without the agent and says so under name, as an
	 * exception from premain ends the JVM. One from install does.
	 */
	public static void premain(String name, String options, Install install) throws Exception {
		String[] property;

		try {
			property = property(options);
		} catch (IllegalArgumentException refused) {
			System.err.println(name + ": " + refused.getMessage());
			return;
		}
		install.run();
		installed(property);
	}

	/*
	 * For the agent's agentmain. Options of another version and a failed
	 * install throw, which the JVM answers to whoever asked it to load
	 * the agent.
	 */
	public static void agentmain(String options, Install install) throws Exception {
		String[] property = property(options);

		install.run();
		installed(property);
	}
}
