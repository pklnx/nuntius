# shellcheck shell=bash
# Sourced first by the resource tests of the agent, control's agent API and the
# publication (pklnx/nuntius#119). Runs the calling script with
# NUNTIUS_RESOURCE_SIZE=target (500 mailboxes), which must pass, and on main
# also with maximum (20,000), which is reported and never fails the caller.
# publicationfixture.Mailboxes has the numbers. A set variable selects one size.
if [ -z "${NUNTIUS_RESOURCE_SIZE:-}" ]; then
 NUNTIUS_RESOURCE_SIZE=target bash "$0"
 if [ "${GITHUB_REF:-}" = refs/heads/main ]; then
  echo "REPORT $(basename "$0"): the largest size, not gated"
  NUNTIUS_RESOURCE_SIZE=maximum bash "$0" || echo "::warning::REPORT $(basename "$0"): the run with 20,000 mailboxes failed (not gated)"
 fi
 exit 0
fi
