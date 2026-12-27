# A Connection sends what is ready in one SENDMSG

ADR-0152 holds how the PDUs a Connection has ready go on its socket together, and why the Send batch this record held, which went through the ring as one `SENDMSG`, was taken out.
