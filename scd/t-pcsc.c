/* t-pcsc.c - Regression tests for the PC/SC backend of scdaemon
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

/* Run scdaemon in server mode with the fake PC/SC driver from
 * fake-pcsc.c and check how it copes with another client using the
 * card between commands and with a card which becomes unpowered.  */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <sys/stat.h>
#include <assuan.h>

#define TEST_PIN "123456"

static int verbose;
static int errorcount;
static const char *scdaemon = "./scdaemon";
static const char *driver = "./fake-pcsc.so";

static struct
{
  char dir[PATH_MAX];
  char status[PATH_MAX];
  char control[PATH_MAX];
  char log[PATH_MAX];
  char notify[PATH_MAX];
  char scdlog[PATH_MAX];
  int notify_fd;
  int notify_wfd;
  int seqno;
  int pin_inquiries;
  assuan_context_t ctx;
} t;


static void
fail (const char *testname, const char *what, gpg_error_t err)
{
  errorcount++;
  fprintf (stderr, "t-pcsc: %s: %s: %s\n", testname, what,
           err? gpg_strerror (err) : "failed");
}


static gpg_error_t
inquire_cb (void *opaque, const char *line)
{
  (void)opaque;

  if (!strncmp (line, "NEEDPIN", 7))
    {
      t.pin_inquiries++;
      return assuan_send_data (t.ctx, TEST_PIN, sizeof TEST_PIN);
    }
  return gpg_error (GPG_ERR_ASS_UNKNOWN_INQUIRE);
}


static gpg_error_t
data_cb (void *opaque, const void *buffer, size_t length)
{
  (void)opaque;
  (void)buffer;
  (void)length;
  return 0;
}


static gpg_error_t
transact (const char *command)
{
  gpg_error_t err;

  err = assuan_transact (t.ctx, command, data_cb, NULL, inquire_cb, NULL,
                         NULL, NULL);
  if (verbose)
    fprintf (stderr, "t-pcsc: %s -> %s\n", command, gpg_strerror (err));
  return err;
}


static gpg_error_t
pkauth (void)
{
  gpg_error_t err;

  err = transact ("SETDATA 000102030405060708090A0B0C0D0E0F10111213");
  if (!err)
    err = transact ("PKAUTH OPENPGP.3");
  return err;
}


static void
inject (const char *event)
{
  FILE *fp = fopen (t.control, "a");

  if (!fp)
    {
      perror (t.control);
      exit (1);
    }
  fprintf (fp, "%d %s\n", ++t.seqno, event);
  fclose (fp);
}


static char *
read_notification (char *buffer, size_t size)
{
  ssize_t n;

  n = read (t.notify_fd, buffer, size - 1);
  if (n <= 0)
    return NULL;
  buffer[n] = 0;
  buffer[strcspn (buffer, "\n")] = 0;
  return buffer;
}


static int
start (const char *testname, const char *reselect, int shared)
{
  const char *argv[12];
  int i = 0;
  gpg_error_t err;

  memset (&t, 0, sizeof t);
  snprintf (t.dir, sizeof t.dir, "t-pcsc-%s-XXXXXX", testname);
  if (!mkdtemp (t.dir))
    {
      perror ("mkdtemp");
      exit (1);
    }
  snprintf (t.status, sizeof t.status, "%s/reader_0.status", t.dir);
  snprintf (t.control, sizeof t.control, "%s/control", t.dir);
  snprintf (t.log, sizeof t.log, "%s/pcsc.log", t.dir);
  snprintf (t.notify, sizeof t.notify, "%s/notify", t.dir);
  snprintf (t.scdlog, sizeof t.scdlog, "%s/scdaemon.log", t.dir);
  if (mkfifo (t.notify, 0600)
      || (t.notify_fd = open (t.notify, O_RDONLY | O_NONBLOCK)) == -1
      || (t.notify_wfd = open (t.notify, O_WRONLY)) == -1
      || fcntl (t.notify_fd, F_SETFL, 0) == -1)
    {
      perror (t.notify);
      exit (1);
    }
  setenv ("FAKE_PCSC_CONTROL", t.control, 1);
  setenv ("FAKE_PCSC_LOG", t.log, 1);
  setenv ("FAKE_PCSC_NOTIFY", t.notify, 1);
  setenv ("FAKE_PCSC_RESELECT", reselect, 1);

  argv[i++] = scdaemon;
  argv[i++] = "--server";
  argv[i++] = "--homedir";
  argv[i++] = t.dir;
  argv[i++] = "--disable-ccid";
  argv[i++] = "--pcsc-driver";
  argv[i++] = driver;
  argv[i++] = "--log-file";
  argv[i++] = t.scdlog;
  argv[i++] = "--debug=app,reader,cardio";
  if (shared)
    argv[i++] = "--pcsc-shared";
  argv[i] = NULL;

  err = assuan_new (&t.ctx);
  if (!err)
    err = assuan_pipe_connect (t.ctx, scdaemon, argv, NULL, NULL, NULL, 0);
  if (err)
    {
      fail (testname, "starting scdaemon", err);
      return -1;
    }
  err = transact ("SERIALNO");
  if (!err)
    err = transact ("READKEY OPENPGP.3");
  if (err)
    {
      fail (testname, "SERIALNO and READKEY", err);
      return -1;
    }
  return 0;
}


static void
remove_file (const char *fname)
{
  if (remove (fname) && errno != ENOENT)
    perror (fname);
}


static void
stop (int errors_before)
{
  assuan_release (t.ctx);
  close (t.notify_fd);
  close (t.notify_wfd);
  if (errorcount != errors_before)
    {
      fprintf (stderr, "t-pcsc: keeping %s\n", t.dir);
      return;
    }
  remove_file (t.status);
  remove_file (t.control);
  remove_file (t.log);
  remove_file (t.notify);
  remove_file (t.scdlog);
  if (rmdir (t.dir))
    perror (t.dir);
}


/* Another client selects the FIDO application between two commands.
 * The next commands must work and the PIN must be asked for again.  */
static void
test_other_client (int shared)
{
  const char *name = shared? "other-client-shared" : "other-client";
  int errors = errorcount;
  gpg_error_t err;

  if (start (name, "keep", shared))
    return;
  if ((err = transact ("GETATTR CHV-STATUS")))
    fail (name, "GETATTR before", err);
  if ((err = pkauth ()))
    fail (name, "PKAUTH before", err);
  inject ("select-fido");
  if ((err = transact ("GETATTR CHV-STATUS")))
    fail (name, "GETATTR after the FIDO application was selected", err);
  inject ("select-fido");
  if ((err = pkauth ()))
    fail (name, "PKAUTH after the FIDO application was selected", err);
  if (t.pin_inquiries != 2)
    {
      fprintf (stderr, "t-pcsc: %s: %d PIN inquiries, expected 2\n",
               name, t.pin_inquiries);
      errorcount++;
    }
  stop (errors);
}


/* Another client selects the FIDO application and then the OpenPGP
 * application again between two commands.  The OpenPGP application is
 * still selected but the card has reset its PIN status, so the PIN
 * must be asked for again.  */
static void
test_other_client_back (int shared)
{
  const char *name = shared? "other-client-back-shared" : "other-client-back";
  int errors = errorcount;
  gpg_error_t err;

  if (start (name, "keep", shared))
    return;
  if ((err = pkauth ()))
    fail (name, "PKAUTH before", err);
  inject ("select-fido");
  inject ("select-openpgp");
  if ((err = pkauth ()))
    fail (name, "PKAUTH after the applications were switched", err);
  if (t.pin_inquiries != 2)
    {
      fprintf (stderr, "t-pcsc: %s: %d PIN inquiries, expected 2\n",
               name, t.pin_inquiries);
      errorcount++;
    }
  stop (errors);
}


/* Two PIN protected commands without interference ask for the PIN
 * once, also with a card which resets its PIN status when the
 * selected application is selected again.  */
static void
test_pin_status (const char *reselect, int shared)
{
  char name[50];
  int errors = errorcount;
  gpg_error_t err;

  snprintf (name, sizeof name, "pin-status-%s%s", reselect,
            shared? "-shared":"");
  if (start (name, reselect, shared))
    return;
  if ((err = pkauth ()))
    fail (name, "first PKAUTH", err);
  if ((err = pkauth ()))
    fail (name, "second PKAUTH", err);
  if (t.pin_inquiries != 1)
    {
      fprintf (stderr, "t-pcsc: %s: %d PIN inquiries, expected 1\n",
               name, t.pin_inquiries);
      errorcount++;
    }
  stop (errors);
}


/* The card becomes unpowered.  The command which notices that fails,
 * as it does for a card reset by another client, but scdaemon must
 * drop the card so that the next SERIALNO finds it again.  */
static void
test_unpowered (int shared)
{
  const char *name = shared? "unpowered-shared" : "unpowered";
  int errors = errorcount;
  gpg_error_t err;
  char buffer[100];
  const char *s;

  if (start (name, "keep", shared))
    return;
  if ((err = transact ("GETATTR CHV-STATUS")))
    fail (name, "GETATTR before", err);
  inject ("unpower");
  if (!transact ("GETATTR CHV-STATUS"))
    fail (name, "GETATTR on the unpowered card did not fail", 0);
  s = read_notification (buffer, sizeof buffer);
  if (!s || strcmp (s, "changed"))
    fail (name, "card state not reread after the unpowered error", 0);
  if ((err = transact ("SERIALNO")))
    fail (name, "SERIALNO after the card was unpowered", err);
  if ((err = transact ("GETATTR CHV-STATUS")))
    fail (name, "GETATTR after the card was unpowered", err);
  stop (errors);
}


/* Every APDU is sent inside a transaction which ends with
 * SCARD_LEAVE_CARD.  */
static void
test_transactions (int shared)
{
  const char *name = shared? "transactions-shared" : "transactions";
  int errors = errorcount;
  char line[200];
  int depth = 0;
  int nbegin = 0;
  int ntransmit = 0;
  FILE *fp;

  if (start (name, "keep", shared))
    return;
  transact ("GETATTR CHV-STATUS");
  pkauth ();
  inject ("select-fido");
  pkauth ();
  assuan_release (t.ctx);
  t.ctx = NULL;

  fp = fopen (t.log, "r");
  if (!fp)
    {
      fail (name, "no log from the fake PC/SC driver", 0);
      stop (errors);
      return;
    }
  while (fgets (line, sizeof line, fp))
    {
      if (!strncmp (line, "begin ", 6))
        {
          nbegin++;
          if (depth++)
            fail (name, "nested transaction", 0);
        }
      else if (!strncmp (line, "end ", 4))
        {
          if (--depth)
            fail (name, "end without begin", 0);
          if (strcmp (line, "end 0\n"))
            fail (name, "transaction not ended with SCARD_LEAVE_CARD", 0);
        }
      else if (!strncmp (line, "transmit ", 9))
        {
          ntransmit++;
          if (strncmp (line, "transmit in ", 12))
            {
              line[strcspn (line, "\n")] = 0;
              fprintf (stderr, "t-pcsc: %s: outside a transaction: %s\n",
                       name, line);
              errorcount++;
            }
        }
    }
  fclose (fp);
  if (!nbegin || !ntransmit)
    fail (name, "no transactions or no APDUs seen", 0);
  stop (errors);
}


int
main (int argc, char **argv)
{
  static char driverpath[PATH_MAX];
  int shared;

  for (argc--, argv++; argc; argc--, argv++)
    {
      if (!strcmp (*argv, "--verbose"))
        verbose = 1;
      else if (!strcmp (*argv, "--scdaemon") && argc > 1)
        {
          scdaemon = *++argv;
          argc--;
        }
      else if (!strcmp (*argv, "--driver") && argc > 1)
        {
          driver = *++argv;
          argc--;
        }
      else
        {
          fprintf (stderr, "usage: t-pcsc [--verbose]"
                   " [--scdaemon FILE] [--driver FILE]\n");
          return 1;
        }
    }
  if (!realpath (driver, driverpath))
    {
      perror (driver);
      return 1;
    }
  driver = driverpath;

  for (shared = 0; shared < 2; shared++)
    {
      test_other_client (shared);
      test_other_client_back (shared);
      test_pin_status ("keep", shared);
      test_pin_status ("reset", shared);
      test_unpowered (shared);
      test_transactions (shared);
    }

  return !!errorcount;
}
