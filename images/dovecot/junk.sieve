# The one Sieve script of the store, for every mailbox (pklnx/nuntius#162): a
# mail with the mark of our filter goes to Junk, every other mail to the inbox.
# Senders cannot set the mark: Postfix on the edge removes it (master.cf,
# cleanup). The image build compiles this file (Dockerfile).
require "fileinto";
if header :is "X-Nuntius-Junk" "yes" {
  fileinto "Junk";
}
