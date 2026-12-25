/* fake-pcsc.c - A fake PC/SC driver for the scdaemon tests
 * Copyright (C) 2026 g10 Code GmbH
 *
 * This file is part of GnuPG.
 *
 * GnuPG is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * GnuPG is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* This library is loaded by scdaemon with --pcsc-driver.  It
 * emulates one reader holding a card with a minimal OpenPGP
 * application and a FIDO application which knows none of the
 * OpenPGP commands.  The test driver controls it through files named
 * by environment variables:
 *
 * FAKE_PCSC_CONTROL  Lines "<seqno> <event>" with the events
 *                    "select-fido" and "select-openpgp" (another
 *                    client selects that application) and "unpower"
 *                    (the card is deactivated).  Each event is applied
 *                    once at the next call which is not inside a
 *                    transaction.
 * FAKE_PCSC_LOG      Every call is appended to this file.
 * FAKE_PCSC_NOTIFY   A FIFO.  After a transmit failed because the card
 *                    is unpowered, the result of the next status
 *                    change query is written to it.
 * FAKE_PCSC_RESELECT "keep" (default) keeps the PIN status when the
 *                    selected application is selected again; "reset"
 *                    resets it.
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
typedef unsigned int dword_t;
#else
typedef unsigned long dword_t;
#endif

struct io_request_s
{
  unsigned long protocol;
  unsigned long pci_len;
};

#ifdef __APPLE__
#pragma pack(1)
#endif
struct readerstate_s
{
  const char *reader;
  void *user_data;
  dword_t current_state;
  dword_t event_state;
  dword_t atrlen;
  unsigned char atr[33];
};
#ifdef __APPLE__
#pragma pack()
#endif

#define E_INVALID_HANDLE   0x80100003
#define E_INSUFFICIENT_BUF 0x80100008
#define E_TIMEOUT          0x8010000A
#define E_SHARING_VIOLATION 0x8010000B
#define E_NOT_TRANSACTED   0x80100016
#define W_UNPOWERED_CARD   0x80100067

#define STATE_CHANGED   0x0002
#define STATE_PRESENT   0x0020
#define STATE_EXCLUSIVE 0x0080
#define STATE_INUSE     0x0100

#define SHARE_EXCLUSIVE 1
#define PROTOCOL_T1     2
#define LEAVE_CARD      0

#define READER_NAME "Fake Reader 00 00"
#define TEST_PIN    "123456"
#define ADMIN_PIN   "12345678"
#define CONTEXT     1

enum applet { APPLET_NONE, APPLET_OPENPGP, APPLET_FIDO };

static const unsigned char atr[] =
  { 0x3b, 0x80, 0x80, 0x01, 0x01 };
static const unsigned char openpgp_aid[] =
  { 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01 };
static const unsigned char fido_aid[] =
  { 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01 };
static const unsigned char full_aid[] =
  { 0x4F, 0x10, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04,
    0xFF, 0xFE, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 };
static const unsigned char rsa1024[] =
  { 0x01, 0x04, 0x00, 0x00, 0x20, 0x00 };

static struct
{
  long card;              /* The handle of the connection or 0.  */
  dword_t share_mode;
  int in_transaction;
  int powered;
  int handle_unpowered;   /* The card was unpowered under this handle.  */
  int notify_pending;
  enum applet selected;
  int verified[3];        /* PIN status of PW1 (81), PW1 (82), PW3.  */
  int events_done;
} card;


static void
log_line (const char *format, const char *arg, unsigned long value)
{
  const char *fname = getenv ("FAKE_PCSC_LOG");
  FILE *fp;

  if (!fname || !(fp = fopen (fname, "a")))
    return;
  fprintf (fp, format, arg, value);
  putc ('\n', fp);
  fclose (fp);
}


static void
select_applet (enum applet applet)
{
  if (applet != card.selected
      || (getenv ("FAKE_PCSC_RESELECT")
          && !strcmp (getenv ("FAKE_PCSC_RESELECT"), "reset")))
    memset (card.verified, 0, sizeof card.verified);
  card.selected = applet;
}


static void
apply_events (void)
{
  const char *fname = getenv ("FAKE_PCSC_CONTROL");
  FILE *fp;
  char line[100];
  int seqno;
  char event[50];

  if (card.in_transaction || !fname || !(fp = fopen (fname, "r")))
    return;
  while (fgets (line, sizeof line, fp))
    {
      if (sscanf (line, "%d %49s", &seqno, event) != 2
          || seqno <= card.events_done)
        continue;
      card.events_done = seqno;
      log_line ("event %s", event, 0);
      if (!strcmp (event, "select-fido"))
        select_applet (APPLET_FIDO);
      else if (!strcmp (event, "select-openpgp"))
        select_applet (APPLET_OPENPGP);
      else if (!strcmp (event, "unpower"))
        {
          card.powered = 0;
          card.handle_unpowered = 1;
          card.selected = APPLET_NONE;
          memset (card.verified, 0, sizeof card.verified);
        }
    }
  fclose (fp);
}


static void
notify (const char *what)
{
  const char *fname = getenv ("FAKE_PCSC_NOTIFY");
  FILE *fp;

  if (!fname || !(fp = fopen (fname, "w")))
    return;
  fprintf (fp, "%s\n", what);
  fclose (fp);
}


static dword_t
reader_state (void)
{
  dword_t state = STATE_PRESENT;

  if (card.card)
    state |= card.share_mode == SHARE_EXCLUSIVE? STATE_EXCLUSIVE:STATE_INUSE;
  return state;
}


long
SCardEstablishContext (dword_t scope, const void *r1, const void *r2,
                       long *r_context)
{
  (void)scope; (void)r1; (void)r2;
  *r_context = CONTEXT;
  return 0;
}

long
SCardReleaseContext (long context)
{
  (void)context;
  return 0;
}

long
SCardCancel (long context)
{
  (void)context;
  return 0;
}

long
SCardListReaders (long context, const char *groups, char *readers,
                  dword_t *readerslen)
{
  static const char names[] = READER_NAME "\0";

  (void)context; (void)groups;
  if (readers)
    {
      if (*readerslen < sizeof names)
        return E_INSUFFICIENT_BUF;
      memcpy (readers, names, sizeof names);
    }
  *readerslen = sizeof names;
  return 0;
}

long
SCardGetStatusChange (long context, dword_t timeout,
                      struct readerstate_s *states, dword_t nstates)
{
  dword_t state;
  long err;

  (void)context; (void)timeout;
  apply_events ();
  state = reader_state ();
  if (!nstates || strcmp (states[0].reader, READER_NAME))
    return E_TIMEOUT;
  if (states[0].current_state == state)
    {
      states[0].event_state = state;
      err = E_TIMEOUT;
    }
  else
    {
      states[0].event_state = state | STATE_CHANGED;
      memcpy (states[0].atr, atr, sizeof atr);
      states[0].atrlen = sizeof atr;
      err = 0;
    }
  log_line ("status-change %s", err? "unchanged":"changed", 0);
  if (card.notify_pending)
    {
      card.notify_pending = 0;
      notify (err? "unchanged":"changed");
    }
  return err;
}

long
SCardConnect (long context, const char *reader, dword_t share_mode,
              dword_t protocols, long *r_card, dword_t *r_protocol)
{
  static long next_handle = 1;

  (void)context; (void)protocols;
  apply_events ();
  if (strcmp (reader, READER_NAME))
    return E_INVALID_HANDLE;
  if (card.card)
    return E_SHARING_VIOLATION;
  card.card = next_handle++;
  card.share_mode = share_mode;
  card.handle_unpowered = 0;
  if (!card.powered)
    {
      card.powered = 1;
      card.selected = APPLET_NONE;
      memset (card.verified, 0, sizeof card.verified);
    }
  *r_card = card.card;
  *r_protocol = PROTOCOL_T1;
  log_line ("connect %s %lu", "", card.card);
  return 0;
}

long
SCardReconnect (long hcard, dword_t share_mode, dword_t protocols,
                dword_t init, dword_t *r_protocol)
{
  (void)share_mode; (void)protocols; (void)init; (void)r_protocol;
  log_line ("reconnect %s%lu", "", hcard);
  return E_INVALID_HANDLE;
}

long
SCardDisconnect (long hcard, dword_t disposition)
{
  log_line ("disconnect %s%lu", "", disposition);
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  card.card = 0;
  card.in_transaction = 0;
  return 0;
}

long
SCardStatus (long hcard, char *reader, dword_t *readerlen, dword_t *r_state,
             dword_t *r_protocol, unsigned char *r_atr, dword_t *atrlen)
{
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  if (*readerlen < sizeof READER_NAME || *atrlen < sizeof atr)
    return E_INSUFFICIENT_BUF;
  strcpy (reader, READER_NAME);
  *readerlen = sizeof READER_NAME;
  *r_state = reader_state ();
  *r_protocol = PROTOCOL_T1;
  memcpy (r_atr, atr, sizeof atr);
  *atrlen = sizeof atr;
  return 0;
}

long
SCardBeginTransaction (long hcard)
{
  apply_events ();
  log_line ("begin %s%lu", "", hcard);
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  if (card.in_transaction)
    return E_SHARING_VIOLATION;
  card.in_transaction = 1;
  return 0;
}

long
SCardEndTransaction (long hcard, dword_t disposition)
{
  log_line ("end %s%lu", "", disposition);
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  if (!card.in_transaction)
    return E_NOT_TRANSACTED;
  card.in_transaction = 0;
  return 0;
}

long
SCardControl (long hcard, dword_t code, const void *sendbuf, dword_t sendlen,
              void *recvbuf, dword_t recvlen, dword_t *r_len)
{
  (void)code; (void)sendbuf; (void)sendlen; (void)recvbuf; (void)recvlen;
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  *r_len = 0;
  return 0;
}


static const unsigned char extcap[10];
static const unsigned char chv_status[7] =
  { 0x00, 0x7f, 0x7f, 0x7f, 0x03, 0x00, 0x03 };
static const unsigned char fprs[60] =
  { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33 };

static const struct
{
  int tag;
  const unsigned char *value;
  size_t len;
} discretionary_dos[] =
  {
    { 0xC0, extcap, sizeof extcap },
    { 0xC1, rsa1024, sizeof rsa1024 },
    { 0xC2, rsa1024, sizeof rsa1024 },
    { 0xC3, rsa1024, sizeof rsa1024 },
    { 0xC4, chv_status, sizeof chv_status },
    { 0xC5, fprs, sizeof fprs }
  };


static size_t
application_related_data (unsigned char *p)
{
  unsigned char dd[200];
  size_t n = 0;
  size_t m;
  size_t i;

  for (i = 0; i < sizeof discretionary_dos / sizeof *discretionary_dos; i++)
    {
      dd[n++] = discretionary_dos[i].tag;
      dd[n++] = discretionary_dos[i].len;
      memcpy (dd + n, discretionary_dos[i].value, discretionary_dos[i].len);
      n += discretionary_dos[i].len;
    }
  memcpy (p, full_aid, sizeof full_aid);
  m = sizeof full_aid;
  p[m++] = 0x73;
  p[m++] = 0x81;
  p[m++] = n;
  memcpy (p + m, dd, n);
  return m + n;
}


static unsigned int
get_data (int tag, unsigned char *out, size_t *outlen)
{
  size_t i;

  if (tag == 0x004F)
    {
      memcpy (out, full_aid + 2, sizeof full_aid - 2);
      *outlen = sizeof full_aid - 2;
      return 0x9000;
    }
  if (tag == 0x006E)
    {
      unsigned char data[250];
      size_t n = application_related_data (data);

      out[0] = 0x6E;
      out[1] = 0x81;
      out[2] = n;
      memcpy (out + 3, data, n);
      *outlen = n + 3;
      return 0x9000;
    }
  for (i = 0; i < sizeof discretionary_dos / sizeof *discretionary_dos; i++)
    if (discretionary_dos[i].tag == tag)
      {
        memcpy (out, discretionary_dos[i].value, discretionary_dos[i].len);
        *outlen = discretionary_dos[i].len;
        return 0x9000;
      }
  return 0x6A88;
}


static unsigned int
read_public_key (unsigned char *out, size_t *outlen)
{
  static const unsigned char head[] =
    { 0x7F, 0x49, 0x81, 0x88, 0x81, 0x81, 0x80 };
  static const unsigned char exponent[] =
    { 0x82, 0x03, 0x01, 0x00, 0x01 };
  size_t n = sizeof head;

  memcpy (out, head, n);
  memset (out + n, 0xC5, 128);
  n += 128;
  memcpy (out + n, exponent, sizeof exponent);
  *outlen = n + sizeof exponent;
  return 0x9000;
}


static int
pin_index (int p2)
{
  return p2 >= 0x81 && p2 <= 0x83? p2 - 0x81 : -1;
}


static unsigned int
openpgp_command (const unsigned char *apdu, size_t apdulen,
                 unsigned char *out, size_t *outlen)
{
  int tag = (apdu[2] << 8) | apdu[3];
  int idx;
  size_t lc;

  switch (apdu[1])
    {
    case 0xCA:
      return get_data (tag, out, outlen);

    case 0x20:
      idx = pin_index (apdu[3]);
      if (idx < 0)
        return 0x6A88;
      if (apdu[2] == 0xFF)
        {
          card.verified[idx] = 0;
          return 0x9000;
        }
      if (apdulen <= 5)
        return card.verified[idx]? 0x9000 : 0x63C3;
      lc = apdu[4];
      if (lc != apdulen - 5
          || lc != strlen (idx == 2? ADMIN_PIN : TEST_PIN)
          || memcmp (apdu + 5, idx == 2? ADMIN_PIN : TEST_PIN, lc))
        return 0x6982;
      card.verified[idx] = 1;
      return 0x9000;

    case 0x47:
      if (apdu[2] != 0x81)
        return 0x6982;
      return read_public_key (out, outlen);

    case 0x88:
      if (!card.verified[1])
        return 0x6982;
      memset (out, 0x01, 128);
      *outlen = 128;
      return 0x9000;

    default:
      return 0x6D00;
    }
}


static unsigned int
card_command (const unsigned char *apdu, size_t apdulen,
              unsigned char *out, size_t *outlen)
{
  enum applet applet = APPLET_NONE;

  *outlen = 0;
  if (apdulen < 4)
    return 0x6700;
  if (apdu[1] == 0xA4)
    {
      if (apdu[2] != 0x04 || apdulen < 5 || apdu[4] + 5 > apdulen)
        return 0x6A82;
      if (apdu[4] >= sizeof openpgp_aid
          && !memcmp (apdu + 5, openpgp_aid, sizeof openpgp_aid))
        applet = APPLET_OPENPGP;
      else if (apdu[4] == sizeof fido_aid
               && !memcmp (apdu + 5, fido_aid, sizeof fido_aid))
        applet = APPLET_FIDO;
      else
        return 0x6A82;
      select_applet (applet);
      return 0x9000;
    }
  if (card.selected == APPLET_OPENPGP)
    return openpgp_command (apdu, apdulen, out, outlen);
  return 0x6D00;
}


long
SCardTransmit (long hcard, const struct io_request_s *send_pci,
               const unsigned char *apdu, dword_t apdulen,
               struct io_request_s *recv_pci,
               unsigned char *buffer, dword_t *buflen)
{
  unsigned char out[300];
  size_t outlen;
  unsigned int sw;

  (void)send_pci; (void)recv_pci;
  apply_events ();
  log_line ("transmit %s %02lX", card.in_transaction? "in":"out",
            apdulen > 1? apdu[1] : 0);
  if (hcard != card.card)
    return E_INVALID_HANDLE;
  if (card.handle_unpowered)
    {
      card.notify_pending = 1;
      return W_UNPOWERED_CARD;
    }
  sw = card_command (apdu, apdulen, out, &outlen);
  if (*buflen < outlen + 2)
    return E_INSUFFICIENT_BUF;
  memcpy (buffer, out, outlen);
  buffer[outlen] = sw >> 8;
  buffer[outlen + 1] = sw;
  *buflen = outlen + 2;
  return 0;
}
