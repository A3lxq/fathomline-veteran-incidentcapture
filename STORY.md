# Case File 7: Incident Capture

Case File 6 ended with Teodor Ibarra proving, live, how far a reused
password and an unauthenticated message bus could carry a stranger
through a ship's own phone system. Case File 7 hands him something
different: not a system to break, but a record of one that already
was.

The operator's insurance carrier wants an incident report before they
will renew anything. Shoreside IT's own answer is almost apologetic --
they don't have a clean story, they have a SPAN port. Somebody, at
some point before this engagement even started, mirrored a chunk of
the shoreside network's own traffic for a completely unrelated
troubleshooting ticket, and nobody ever deleted the capture. When the
carrier's questions started, shoreside security pulled it back out,
cross-checked it against their own SSH host-key register, and handed
both files to Teodor with a simple ask: tell us what actually happened
on the wire, for the record, because right now all we have is a file
and a bad feeling.

Nothing in these two files is alive. There is no service left running
from whatever this was, no account left open, nothing left to log into
-- just a packet capture and an asset list, sitting still, exactly the
way real evidence does after the fact. Teodor opens the capture the
way he opens every capture: assuming nothing is encrypted that didn't
have to be, and assuming every operator who ever touched this network
left something readable behind, because on this network, so far, they
always have.

It doesn't disappoint. An FTP server still answering with a vendor
banner nobody bothered to scrub. A credential, in the clear, moving
between a file server and a workstation that had no business trusting
each other that much. A share answering anonymous requests it should
have refused outright. A DNS resolver faithfully forwarding query
after query of a domain that was never a domain -- just a channel,
built out of the one protocol every network lets through without
asking questions. An upload that looks like a firmware patch and isn't
one. A header nobody meant to leave switched on. A ping sweep that
wasn't a ping sweep. An SSH session, mid-flap, presenting a host key
that matches nothing shoreside IT ever actually issued -- proof,
sitting right there in the part of the handshake that was never
supposed to need protecting, that whatever answered on that IP for
those few seconds wasn't the device shoreside IT thinks it is. A
shipboard RTU answering SNMP on a network flat enough that an RTU
should never have been reachable in the first place. And, at the
bottom of it, an open cache somebody filled with a note -- not hidden,
not protected, just typed in by whoever was confident enough that
nobody reconstructing this later would ever get this far.

Teodor doesn't need to attack anything to close this case file. He
just needs to read it correctly. Every operator who ever touched this
network believed, at the time, that nobody was watching the wire. For
the length of this capture, at least, somebody was -- it just took
until now for anyone to look.
