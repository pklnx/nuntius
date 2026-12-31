-- Nuntius, filter role: the points for mail from outside (pklnx/nuntius#165). Only the
-- table; spam.lua reads it and says how each thing is found. Without this file, or if it is
-- broken, rspamd does not start.
--
-- Names in capitals are symbols of rspamd's own modules, the others are findings of spam.lua.
-- Every kind has a most: things of one kind often come together, and ordinary mail from a
-- small server has several of them. The first three kinds together stay below `refuse`: only with the
-- words that the filter has learned, or with a block list, can a mail reach it (scripts/filter-test.sh,
-- part spam, adds them up).
return {
  refuse = 15, -- from here on: 554
  junk = 6, -- from here on: into the folder Junk
  delay = 4, -- from here on: 451 at the first try

  sender = {
    most = 6,
    own_address = 6, -- one of our addresses, and nothing shows that the mail is from us
    DMARC_POLICY_REJECT = 6, -- the sender's domain asks to refuse such a mail
    DMARC_POLICY_QUARANTINE = 3, -- it asks to put it aside
    several_from = 6, -- several addresses in From, so no DMARC, and not all are confirmed
    R_SPF_FAIL = 1,
    broken_signature = 1,
  },
  form = {
    most = 3,
    wrong_name = 2, -- the server greets with an address that is not its own
    short_name = 1, -- or with a name without a domain
    no_client_name = 1, -- its address has no name in the DNS
    dial_up = 1, -- or one of a private connection
    no_mail_server = 1, -- nobody can answer to the sender's domain
    no_date = 1,
    no_message_id = 1,
    capitals = 1, -- the whole subject
  },
  content = {
    most = 5,
    program = 5, -- also in an archive
    macro = 4, -- starts by itself, and writes, loads or runs something
    similar_link = 3, -- the text of a link has a name that looks like the one it opens
    other_link = 1, -- or quite another one, as in many newsletters
    address_link = 3, -- a link to a public address without a name
    phishing_guess = 3, -- of ClamAV
    mixed_letters = 2, -- a Cyrillic letter inside a Latin word
    hidden_text = 1,
  },
  -- What block lists of others say (lists.lua). All are off unless the operator switches them on.
  lists = {
    most = 8,
    listed_address = 5, -- the address that the mail comes from
    listed_dial_up = 2, -- it is one that should send its mail through its provider
    listed_domain = 5, -- the domain of a link or of a signature
    abused_domain = 2, -- the same, but the domain of somebody whose website others misuse
  },
  -- What the words of the mail say, at most: rspamd's Bayes, which counts from 200 learned mails
  -- of each kind on.
  learned = { BAYES_SPAM = 7, BAYES_HAM = -3 },
  -- A mailing list changes mails, so what the sender's domain asks for counts less: the
  -- points in place of those above. With a link that a newsletter also has it stays below junk.
  through_list = { DMARC_POLICY_REJECT = 4, DMARC_POLICY_QUARANTINE = 2 },

  -- Program files: only what Windows, macOS or Android start with a double click.
  programs = [[
    exe com scr pif bat cmd msi msix msixbundle appx appxbundle appinstaller application
    cpl hta js jse vbs vbe wsf wsh lnk jar msc xll
    pkg mpkg command terminal
    apk]],
  -- These are also ordinary parts of a website or of a larger program. In an archive they
  -- count only if it has nothing else, or if the name pretends to be a document.
  parts_of_programs = 'js com jar',
  documents = 'pdf doc docx xls xlsx ppt pptx odt ods rtf txt jpg jpeg png gif tif tiff zip',
}
