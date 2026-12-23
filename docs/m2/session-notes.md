# M2 session notes

These notes were written by my reviewer at the end of each session, from that session's results.

## Session 1 - log paths

- **What it does:** the victim's SSH logs reach Splunk through a forwarder with certificates on both ends. The firewall's logs arrive by UDP syslog in their own index.
- **Why it's built this way:** plain syslog can't prove origin. Each sender gets its own certificate for identity, revocation and containment. The firewall's licence can't do strong encryption and its TCP format gets corrupted in Splunk, so it uses UDP with loss measured.
- **What breaks it:** a stolen victim key, since a certificate holder can also choose its index. The firewall's logs remain unproven. And one connection isn't one log line.
