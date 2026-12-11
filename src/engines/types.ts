import type { Finding } from "../core/finding.js";

export interface EngineOutput {
  findings: Finding[];
  warnings: string[];
  /**
   * Files the engine started but did not finish (a rule timed out on them even after a retry), so
   * some checks never ran there. Reported next to the findings; never read as "checked, clean".
   */
  partial?: string[];
  /**
   * Parts of the project the engine could see but not check, each a sentence naming the file, how much
   * and why (e.g. Maven dependencies whose versions come from a parent POM). Reported up front.
   */
  unchecked?: string[];
}
