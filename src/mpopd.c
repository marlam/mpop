/*
 * mpopd.c
 *
 * This file is part of mpop, a POP3 client.
 *
 * Copyright (C) 2021, 2022, 2023, 2024, 2025, 2026, 2027
 * Martin Lambers <marlam@marlam.de>
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */


#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#include <stdatomic.h>
_Static_assert(ATOMIC_INT_LOCK_FREE == 2);
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef __APPLE__
#define st_mtim st_mtimespec
#endif
#include <time.h>
#include <syslog.h>
#include <getopt.h>
extern char *optarg;
extern int optind;

#include "net.h"
#include "password.h"
#include "eval.h"
#include "tools.h"
#include "xalloc.h"

#if HAVE_TLS
# include "mtls.h"
#endif


/* Built-in defaults */
static const char* DEFAULT_INTERFACE = "127.0.0.1";
static const int DEFAULT_PORT = 1100;
static const int DEFAULT_MAX_SESSIONS = 16;
static const int SOCKET_TIMEOUT_SECONDS = 60;
static const int AUTH_DELAY_SECONDS = 1;
static const int AUTH_DELAY_EXPIRATION_SECONDS = 60;
#define POP3_BUFSIZE 1024

/* Logging */

typedef enum {
    log_info = 0,
    log_error = 1,
    log_nothing = 2
} log_level_t;

typedef struct {
    FILE* file; /* if NULL then use syslog */
    log_level_t level;
} log_t;

void log_open(int log_to_syslog, const char* log_file_name, log_t* log)
{
    log->file = NULL;
    log->level = log_info; /* default currently hard-coded */
    int log_file_open_failure = 0;
    if (log_file_name) {
        log->file = fopen(log_file_name, "a");
        if (!log->file) {
            log_file_open_failure = 1;
            log_to_syslog = 1;
        } else {
            setlinebuf(log->file);
        }
    }
    if (log_to_syslog) {
        openlog("mpopd", LOG_PID, LOG_MAIL);
        if (log_file_open_failure)
            syslog(LOG_ERR, "cannot open log file, using syslog instead");
    }
    if (!log_file_name && !log_to_syslog) {
        log->level = log_nothing;
    }
}

void log_close(log_t* log)
{
    if (log->level < log_nothing) {
        if (log->file)
            fclose(log->file);
        else
            closelog();
    }
}

void
#ifdef __GNUC__
__attribute__ ((format (printf, 3, 4)))
#endif
log_msg(log_t* log,
        log_level_t msg_level,
        const char* msg_format, ...)
{
    if (msg_level >= log->level) {
        if (log->file) {
            long long pid = getpid();
            time_t t = time(NULL);
            struct tm* tm = localtime(&t);
            char msgbuf[1024];
            int len = strftime(msgbuf, sizeof(msgbuf), "%F %T", tm);
            len += snprintf(msgbuf + len, sizeof(msgbuf) - len, " mpopd[%lld] %s: ",
                    pid, msg_level >= log_error ? "error" : "info");
            va_list args;
            va_start(args, msg_format);
            len += vsnprintf(msgbuf + len, sizeof(msgbuf) - len, msg_format, args);
            va_end(args);
            if (len < (int)sizeof(msgbuf) - 2) {
                msgbuf[len] = '\n';
                msgbuf[len + 1] = '\0';
            } else {
                msgbuf[sizeof(msgbuf) - 2] = '\n';
                msgbuf[sizeof(msgbuf) - 1] = '\0';
            }
            fputs(msgbuf, log->file);
        } else {
            int priority = (msg_level >= log_error ? LOG_ERR : LOG_INFO);
            va_list args;
            va_start(args, msg_format);
            vsyslog(priority, msg_format, args);
            va_end(args);
        }
    }
}

/* Representation of one mail */

typedef struct {
    char* filename;
    char* uid;
    unsigned long long size;
    struct timespec mtime;
    int marked_as_deleted;
} mail_t;

int mail_compare_mtime(const void* m1, const void* m2)
{
    const mail_t* mail1 = m1;
    const mail_t* mail2 = m2;

    int cmp;
    if (mail1->mtime.tv_sec < mail2->mtime.tv_sec) {
        cmp = -1;
    } else if (mail1->mtime.tv_sec == mail2->mtime.tv_sec) {
        if (mail1->mtime.tv_nsec < mail2->mtime.tv_nsec) {
            cmp = -1;
        } else if (mail1->mtime.tv_nsec == mail2->mtime.tv_nsec) {
            /* In this unlikely case, we additionally look at the uid
             * (which cannot be identical) so that the mail ordering
             * is consistent between sessions even if time stamps
             * match exactly. */
            cmp = strcmp(mail1->uid, mail2->uid);
        } else {
            cmp = +1;
        }
    } else {
        cmp = +1;
    }
    return cmp;
}

/* POP3 session */

typedef struct {
    log_t log;
    int fd_in;
    int fd_out;
#ifdef HAVE_TLS
    mtls_t mtls;
#endif /* HAVE_TLS */
    char* tls_description;
    char buffer[POP3_BUFSIZE];
    readbuf_t readbuf;
} pop3_session_t;

void pop3_session_init(pop3_session_t* session,
        int log_to_syslog, const char* log_file,
        int fd_in, int fd_out)
{
    log_open(log_to_syslog, log_file, &session->log);
    session->fd_in = fd_in;
    session->fd_out = fd_out;
#ifdef HAVE_TLS
    mtls_clear(&session->mtls);
#endif
    session->tls_description = NULL;
    readbuf_init(&session->readbuf);
}

void pop3_session_close(pop3_session_t* session)
{
#ifdef HAVE_TLS
    mtls_close(&session->mtls);
#endif
    free(session->tls_description);
    log_close(&session->log);
}

/* Representation of an authorized session */

typedef struct {
    FILE* lockf;
    unsigned long long mail_count;
    mail_t* mails;
} auth_session_t;

/* Advisory locks on the mailbox */

FILE* get_lock(const char* lockfile)
{
    FILE* lockf = fopen(lockfile, "w");
    if (!lockf)
        return NULL;
    int lockfd = fileno(lockf);
    struct flock lock;
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    if (fcntl(lockfd, F_SETLK, &lock) != 0) {
        fclose(lockf);
        return NULL;
    }
    return lockf;
}

void release_lock(FILE* lockf)
{
    int lockfd = fileno(lockf);
    struct flock lock;
    lock.l_type = F_UNLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    fcntl(lockfd, F_SETLK, &lock);
    fclose(lockf);
}

/* Initialize POP3 session by locking the mailbox and reading its current state */

int move_from_new_to_cur(const char* maildir, size_t maildir_len)
{
    char* maildirnew = malloc(maildir_len + 4 + 1);
    if (!maildirnew)
        return 0;
    strcpy(maildirnew, maildir);
    strcat(maildirnew, "/new");
    DIR* dir = opendir(maildirnew);
    if (!dir) {
        free(maildirnew);
        return 0;
    }
    free(maildirnew);

    int rename_failure_count = 0;
    errno = 0;
    struct dirent* dirent;
    while ((dirent = readdir(dir)) != NULL) {
        if (dirent->d_name[0] == '.') /* don't touch this */
            continue;

        size_t mail_new_len = maildir_len + 5 + strlen(dirent->d_name);
        size_t mail_cur_len = mail_new_len + 3;
        char* mail_new = malloc(mail_new_len + 1);
        char* mail_cur = malloc(mail_cur_len + 1);
        if (!mail_new || !mail_cur) {
            free(mail_new);
            free(mail_cur);
            closedir(dir);
            return 0;
        }
        strcpy(mail_new, maildir);
        strcat(mail_new, "/new/");
        strcat(mail_new, dirent->d_name);
        strcpy(mail_cur, maildir);
        strcat(mail_cur, "/cur/");
        strcat(mail_cur, dirent->d_name);
        strcat(mail_cur, ":2,");
        if (rename(mail_new, mail_cur) != 0) {
            rename_failure_count++;
        }
        free(mail_new);
        free(mail_cur);
        errno = 0;
    }
    int ret = (errno == 0 ? rename_failure_count : -1);
    closedir(dir);
    return ret;
}

void end_authorized_session(auth_session_t* auth_session)
{
    release_lock(auth_session->lockf);
    for (unsigned long long i = 0; i < auth_session->mail_count; i++) {
        free(auth_session->mails[i].filename);
        free(auth_session->mails[i].uid);
    }
    free(auth_session->mails);
}

int initialize_authorized_session(auth_session_t* auth_session, const char* maildir)
{
    auth_session->lockf = NULL;
    auth_session->mail_count = 0;
    auth_session->mails = NULL;

    /* Get exclusive adisory lock */
    size_t maildir_len = strlen(maildir);
    const char* lockfilebasename = "mpopd.lock";
    char* lockfilename = malloc(maildir_len + 1 + strlen(lockfilebasename) + 1);
    if (!lockfilename)
        return 1;
    strcpy(lockfilename, maildir);
    strcat(lockfilename, "/");
    strcat(lockfilename, lockfilebasename);
    auth_session->lockf = get_lock(lockfilename);
    free(lockfilename);
    if (!auth_session->lockf)
        return 1;

    /* Move all mails from new to cur. Ignore errors. */
    move_from_new_to_cur(maildir, maildir_len);

    /* Read the maildir contents */
    char* maildircur = malloc(maildir_len + 4 + 1);
    if (!maildircur) {
        release_lock(auth_session->lockf);
        return 1;
    }
    strcpy(maildircur, maildir);
    strcat(maildircur, "/cur");
    DIR* dir = opendir(maildircur);
    if (!dir) {
        free(maildircur);
        release_lock(auth_session->lockf);
        return 1;
    }
    for (;;) {
        errno = 0;

        if (auth_session->mail_count == SIZE_MAX / sizeof(mail_t)) {
            /* ignore additional mails to prevent overflow */
            break;
        }

        struct dirent* dirent;
        dirent = readdir(dir);
        if (!dirent)
            break;
        if (dirent->d_name[0] == '.') /* don't touch this */
            continue;

        char* colon_in_d_name = strchr(dirent->d_name, ':');
        if (colon_in_d_name && strchr(colon_in_d_name + 1, 'T')) {
            /* this mail is marked as deleted, ignore it */
            continue;
        }
        char* mailfilename = malloc(maildir_len + 4 + 1 + strlen(dirent->d_name) + 1);
        if (!mailfilename) {
            /* ignore ENOMEM, treat as end-of-directory */
            errno = 0;
            break;
        }
        strcpy(mailfilename, maildircur);
        strcat(mailfilename, "/");
        strcat(mailfilename, dirent->d_name);
        struct stat statbuf;
        if (stat(mailfilename, &statbuf) != 0 || ((statbuf.st_mode & S_IFMT) != S_IFREG)) {
            /* ignore this un-statable or non-regular file */
            free(mailfilename);
            continue;
        }
        char* uid;
        if (colon_in_d_name) {
            uid = strndup(dirent->d_name, colon_in_d_name - dirent->d_name);
        } else {
            uid = strdup(dirent->d_name);
        }
        if (!uid) {
            /* ignore ENOMEM, treat as end-of-directory */
            free(mailfilename);
            errno = 0;
            break;
        }
        /* TODO: having one realloc() per mail is inefficient; write a smarter function
         * to increase the array size in larger steps */
        mail_t* new_mail_array = realloc(auth_session->mails, (auth_session->mail_count + 1) * sizeof(mail_t));
        if (!new_mail_array) {
            /* ignore ENOMEM, treat as end-of-directory */
            free(mailfilename);
            free(uid);
            errno = 0;
            break;
        }

        mail_t mail = {
            .filename = mailfilename,
            .uid = uid,
            .size = statbuf.st_size,
            .mtime = { .tv_sec = statbuf.st_mtim.tv_sec, .tv_nsec = statbuf.st_mtim.tv_nsec },
            .marked_as_deleted = 0
        };
        auth_session->mail_count += 1;
        auth_session->mails = new_mail_array;
        auth_session->mails[auth_session->mail_count - 1] = mail;
    }
    free(maildircur);
    if (errno != 0) {
        end_authorized_session(auth_session);
        closedir(dir);
        return 1;
    }
    closedir(dir);

    /* Sort mails according to their time of last modification (mtime)
     * so that they are presented to the client in the order one would expect. */
    qsort(auth_session->mails, auth_session->mail_count, sizeof(mail_t), mail_compare_mtime);

    return 0;
}

/* Read and write POP3 commands */

int pop3_gets(pop3_session_t* session, size_t *len)
{
    char* errstr = NULL;
    int e = 0;

#ifdef HAVE_TLS
    if (mtls_is_active(&session->mtls)) {
        e = (mtls_gets(&session->mtls, &(session->readbuf),
                    session->buffer, sizeof(session->buffer),
                    len, &errstr) != TLS_EOK);
    } else {
#endif /* HAVE_TLS */
        e = (net_gets(session->fd_in, &(session->readbuf),
                    session->buffer, sizeof(session->buffer),
                    len, &errstr) != NET_EOK);
#ifdef HAVE_TLS
    }
#endif /* HAVE_TLS */
    if (e) {
        *len = 0;
        log_msg(&session->log, log_error, "input error: %s", errstr);
        free(errstr);
        return 1;
    }
    return 0;
}

int pop3_read_line(pop3_session_t* session)
{
    size_t l;
    if (pop3_gets(session, &l) != 0) {
        return 1;
    }
    if (l < 1 || session->buffer[l - 1] != '\n') {
        log_msg(&session->log, log_error, "client sent invalid command (too short or too long)");
        return 1;
    }
    session->buffer[l - 1] = '\0';
    if (l >= 2 && session->buffer[l - 2] == '\r') {
        session->buffer[l - 2] = '\0';
    }
    return 0;
}

int pop3_write(pop3_session_t* session, const char* string, size_t len)
{
    char* errstr = NULL;
    int e = 0;
#ifdef HAVE_TLS
    if (mtls_is_active(&session->mtls)) {
        e = (mtls_puts(&session->mtls, string, len, &errstr) != TLS_EOK);
    } else {
#endif /* HAVE_TLS */
        e = (net_puts(session->fd_out, string, len, &errstr) != NET_EOK);
#ifdef HAVE_TLS
    }
#endif /* HAVE_TLS */
    if (e != 0) {
        log_msg(&session->log, log_error, "output error: %s", errstr);
        free(errstr);
    }
    return e;
}

#ifdef __GNUC__
int pop3_write_line(pop3_session_t* session, const char *format, ...)
    __attribute__ ((format (printf, 2, 3)));
#endif

int pop3_write_line(pop3_session_t* session, const char *format, ...)
{
    char line[POP3_BUFSIZE];
    int count;
    va_list args;

    va_start(args, format);
    count = vsnprintf(line, sizeof(line) - 2, format, args);
    va_end(args);
    if (count < 0 || count >= (int)sizeof(line) - 2) {
        log_msg(&session->log, log_error, "cannot send POP3 line");
        return 1;
    }
    line[count++] = '\r';
    line[count++] = '\n';
    line[count] = '\0';

    return pop3_write(session, line, count);
}

/* Send CAPA response to client */
int send_pop3_capa_response(pop3_session_t* session, int advertise_stls)
{
    const char* capa_response_without_stls =
        "+OK\r\n"
        "PIPELINING\r\n"
        "UIDL\r\n"
        "USER\r\n"
        ".\r\n";
    const char* capa_response_with_stls =
        "+OK\r\n"
        "PIPELINING\r\n"
        "STLS\r\n"
        "UIDL\r\n"
        "USER\r\n"
        ".\r\n";
    const char* capa_response = (advertise_stls ? capa_response_with_stls : capa_response_without_stls);
    return pop3_write(session, capa_response, strlen(capa_response));
}

/* Send RETR response to client.
 * This is adapted from the msmtp smtp_send_mail(). */
int send_pop3_retr_response(pop3_session_t* session, FILE* in)
{
    char bigbuffer[POP3_BUFSIZE + 3]; /* buffer + leading dot + ending CRLF */
    char *buffer;
    size_t len;
    char *send_buf;
    int in_header;
    int line_starts;
    int line_continues;

    bigbuffer[0] = '.';
    buffer = bigbuffer + 1;
    in_header = 1;
    line_continues = 0;
    if (!in)
        return 1;

    for (;;) {
        if (!fgets(buffer, POP3_BUFSIZE, in)) {
            if (ferror(in))
                return 1;
            else
                break;
        }
        len = strlen(buffer);
        if (len == 0)
            break;
        line_starts = !line_continues;
        if (len > 0 && buffer[len - 1] == '\n') {
            /* first case: we have a line end */
            buffer[--len] = '\0';
            if (len > 0 && buffer[len - 1] == '\r') {
                buffer[--len] = '\0';
            }
            line_continues = 0;
        } else if (len == POP3_BUFSIZE - 1) {
            /* second case: the line continues */
            if (buffer[len - 1] == '\r') {
                /* We have CRLF that is divided by the buffer boundary. Since CR
                 * may not appear alone in a mail according to RFC2822, we
                 * know that the next buffer will be "\n\0", so it's safe to
                 * just delete the CR. */
                buffer[--len] = '\0';
            }
            line_continues = 1;
        } else {
            /* third case: this is the last line, and it lacks a newline
             * character */
            line_continues = 0;
        }
        if (line_starts && in_header && buffer[0] == '\0') {
            in_header = 0;
        }
        /* TODO: if in_header is 0, we can start counting mail body lines
         * to implement the TOP command later. */
        send_buf = buffer;
        size_t send_len = len;
        if (line_starts && buffer[0] == '.') {
            /* Quote the leading dot with another dot */
            send_buf = bigbuffer;
            send_len++;
        }
        if (!line_continues) {
            /* Append CRLF */
            buffer[len] = '\r';
            buffer[len + 1] = '\n';
            buffer[len + 2] = '\0';
            send_len += 2;
        }
        if (pop3_write(session, send_buf, send_len) != 0) {
            return 1;
        }
    }

    return 0;
}

/* Get a message number from a string. Message numbers start at 1,
 * so if this function succeeds then n > 0. */
int get_message_number(const char* s, unsigned long long* n)
{
    if (!(s[0] >= '0' && s[0] <= '9')) {
        /* strtoull() would accept leading spaces and a plus or even a minus
         * sign; we don't want that here */
        return 1;
    }
    errno = 0;
    char* endptr;
    *n = strtoull(s, &endptr, 10);
    if (errno == ERANGE || (*endptr != '\0') || *n == 0) {
        return 1;
    }
    return 0;
}

/* Table of user/password pairs and corresponding maildir */
typedef struct {
    char* user;
    char* password;
    char* maildir;
} user_t;

/* POP3 session with input and output from FILE descriptors.
 *
 * Return value:
 * 0 if the session ended normally / successfully
 * 1 if the session had errors and/or was aborted
 * 2 same as 1 and the session had authentication failures
 */
int mpopd_session(pop3_session_t* session,
        const char* tls_cert_file,
        const char* tls_key_file,
        const char* tls_priorities,
        int tls_starttls,
        const user_t* users, size_t user_count,
        int impose_auth_delay)
{
    int tls_active;
    char buf2[POP3_BUFSIZE];
    int authorized = 0;
    auth_session_t auth_session;

    tls_active = 0;
#if HAVE_TLS
    if (tls_cert_file) {
        char* errstr = NULL;
        log_msg(&session->log, log_info, "initializing TLS");
        if (mtls_init_server(&session->mtls, tls_cert_file, tls_key_file, tls_priorities, &errstr) != TLS_EOK) {
            log_msg(&session->log, log_error, "TLS initialization failed: %s", errstr);
            free(errstr);
            return 1;
        }
        if (!tls_starttls) {
            log_msg(&session->log, log_info, "starting TLS");
            if (mtls_start(&session->mtls, session->fd_in, session->fd_out, NULL, &session->tls_description, &errstr) != TLS_EOK) {
                log_msg(&session->log, log_error, "%s", errstr);
                free(errstr);
                return 1;
            }
            tls_active = 1;
            log_msg(&session->log, log_info, "TLS established: %s", session->tls_description);
        }
    }
#else
    (void)tls_cert_file;
    (void)tls_key_file;
    (void)tls_priorities;
    (void)tls_starttls;
#endif

    int advertise_stls = tls_cert_file && tls_starttls;

    /* AUTHORIZATION state */
    log_msg(&session->log, log_info, "starting POP3 session");
    if (pop3_write_line(session, "+OK mpopd ready.") != 0)
        return 1;
    while (!authorized) {
        if (pop3_read_line(session) != 0) {
            log_msg(&session->log, log_error, "input error, session aborted");
            return 1;
        }
        if (strcasecmp(session->buffer, "QUIT") == 0) {
            log_msg(&session->log, log_info, "client ended session");
            if (pop3_write_line(session, "+OK") != 0)
                return 1;
            return 0;
        } else if (strcasecmp(session->buffer, "CAPA") == 0) {
            if (send_pop3_capa_response(session, advertise_stls) != 0)
                return 1;
            continue;
        } else if (advertise_stls && strcasecmp(session->buffer, "STLS") == 0) {
            advertise_stls = 0;
            if (!readbuf_is_empty(&session->readbuf)) {
                log_msg(&session->log, log_error, "client tried to inject commands after STLS; aborting session");
                pop3_write_line(session, "-ERR pipelining not allowed");
                return 1;
            }
#if HAVE_TLS
            /* If any unsolicited data is still sitting in the socket, it will be
             * interpreted as part of the handshake, which will then fail. */
            if (pop3_write_line(session, "+OK") != 0)
                return 1;
            log_msg(&session->log, log_info, "starting TLS");
            char* errstr = NULL;
            if (mtls_start(&session->mtls, session->fd_in, session->fd_out, NULL, &session->tls_description, &errstr) != TLS_EOK) {
                log_msg(&session->log, log_error, "%s", errstr);
                free(errstr);
                return 1;
            }
            tls_active = 1;
            log_msg(&session->log, log_info, "TLS established: %s", session->tls_description);
            continue;
#else
            /* can never be reached, but just to make sure... */
            log_msg(&session->log, log_error, "internal error: TLS support unavailable");
            pop3_write_line(session, "-ERR internal error");
            return 1;
#endif
        } else if (strncasecmp(session->buffer, "USER ", 5) == 0) {
            if (tls_cert_file && !tls_active) {
                log_msg(&session->log, log_info, "client tried to authenticate without TLS, session aborted");
                pop3_write_line(session, "-ERR Must issue STLS first");
                return 1;
            }
            strcpy(buf2, session->buffer + 5);
            log_msg(&session->log, log_info, "client started authorization");
            if (pop3_write_line(session, "+OK") != 0)
                return 1;
            if (pop3_read_line(session) != 0) {
                log_msg(&session->log, log_error, "input error, session aborted");
                return 1;
            }
            if (strncasecmp(session->buffer, "PASS ", 5) == 0) {
                if (impose_auth_delay)
                    sleep(AUTH_DELAY_SECONDS);
                /* user parameter is in buf2 and password parameter in session->buffer + 5 */
                /* first find the corresponding user in the table */
                /* TODO: we could do binary search in a sorted array but it seems overkill */
                size_t user_index;
                for (user_index = 0; user_index < user_count; user_index++)
                    if (strcmp(buf2, users[user_index].user) == 0)
                        break;
                /* next check if the password matches too */
                if (user_index < user_count && strcmp(session->buffer + 5, users[user_index].password) == 0) {
                    /* then try to initialize the auth_session */
                    if (initialize_authorized_session(&auth_session, users[user_index].maildir) == 0) {
                        authorized = 1;
                        log_msg(&session->log, log_info, "user %s authorized and mailbox locked",
                                users[user_index].user);
                        if (pop3_write_line(session, "+OK") != 0) {
                            end_authorized_session(&auth_session);
                            return 1;
                        }
                    } else {
                        log_msg(&session->log, log_info, "authorization for user %s failed: cannot lock mailbox",
                                users[user_index].user);
                        pop3_write_line(session, "-ERR cannot access mailbox");
                        return 1;
                    }
                } else {
                    log_msg(&session->log, log_info, "authorization for user %s failed: invalid credentials",
                            sanitize_string(buf2));
                    pop3_write_line(session, "-ERR authorization failed");
                    return 2;
                }
            } else {
                log_msg(&session->log, log_info, "authorization for user %s failed: USER not followed by PASS",
                        sanitize_string(buf2));
                pop3_write_line(session, "-ERR authorization failed");
                return 2;
            }
        } else {
            if (pop3_write_line(session, "-ERR command not understood") != 0)
                return 1;
        }
    }

    /* TRANSACTION state */
    advertise_stls = 0; /* STLS is only valid in AUTHORIZATION state */
    log_msg(&session->log, log_info, "starting transaction phase with %llu mails in mailbox", auth_session.mail_count);
    int error = 0;
    unsigned long long msgnum; /* message numbers start at 1! */
    for (;;) {
        if (pop3_read_line(session) != 0) {
            log_msg(&session->log, log_error, "input error, session aborted");
            error = 1;
            break;
        }
        if (strcasecmp(session->buffer, "QUIT") == 0) {
            log_msg(&session->log, log_info, "client ended transaction phase");
            if (pop3_write_line(session, "+OK") != 0)
                error = 1;
            break;
        } else if (strcasecmp(session->buffer, "NOOP") == 0) {
            if (pop3_write_line(session, "+OK") != 0) {
                error = 1;
                break;
            }
        } else if (strcasecmp(session->buffer, "CAPA") == 0) {
            if (send_pop3_capa_response(session, advertise_stls) != 0) {
                error = 1;
                break;
            }
        } else if (strcasecmp(session->buffer, "RSET") == 0) {
            for (unsigned long long i = 0; i < auth_session.mail_count; i++)
                auth_session.mails[i].marked_as_deleted = 0;
            if (pop3_write_line(session, "+OK") != 0) {
                error = 1;
                break;
            }
        } else if (strcasecmp(session->buffer, "STAT") == 0) {
            unsigned long long undeleted_mail_count = 0;
            unsigned long long undeleted_total_size = 0;
            for (unsigned long long i = 0; i < auth_session.mail_count; i++) {
                if (!(auth_session.mails[i].marked_as_deleted)) {
                    undeleted_mail_count++;
                    undeleted_total_size += auth_session.mails[i].size;
                }
            }
            if (pop3_write_line(session, "+OK %llu %llu", undeleted_mail_count, undeleted_total_size) != 0) {
                error = 1;
                break;
            }
        } else if (strcasecmp(session->buffer, "LIST") == 0) {
            if (pop3_write_line(session, "+OK") != 0) {
                error = 1;
                break;
            }
            for (unsigned long long i = 0; i < auth_session.mail_count; i++) {
                if (!(auth_session.mails[i].marked_as_deleted)) {
                    if (pop3_write_line(session, "%llu %llu", i + 1, auth_session.mails[i].size) != 0) {
                        error = 1;
                        break;
                    }
                }
            }
            if (error)
                break;
            if (pop3_write_line(session, ".") != 0) {
                error = 1;
                break;
            }
        } else if (strncasecmp(session->buffer, "LIST ", 5) == 0 && get_message_number(session->buffer + 5, &msgnum) == 0) {
            if (msgnum <= auth_session.mail_count && !(auth_session.mails[msgnum - 1].marked_as_deleted)) {
                if (pop3_write_line(session, "+OK %llu %llu", msgnum, auth_session.mails[msgnum - 1].size) != 0) {
                    error = 1;
                    break;
                }
            } else {
                if (pop3_write_line(session, "-ERR") != 0) {
                    error = 1;
                    break;
                }
            }
        } else if (strcasecmp(session->buffer, "UIDL") == 0) {
            if (pop3_write_line(session, "+OK") != 0) {
                error = 1;
                break;
            }
            for (unsigned long long i = 0; i < auth_session.mail_count; i++) {
                if (!(auth_session.mails[i].marked_as_deleted)) {
                    if (pop3_write_line(session, "%llu %s", i + 1, auth_session.mails[i].uid) != 0) {
                        error = 1;
                        break;
                    }
                }
            }
            if (error)
                break;
            if (pop3_write_line(session, ".") != 0) {
                error = 1;
                break;
            }
        } else if (strncasecmp(session->buffer, "UIDL ", 5) == 0 && get_message_number(session->buffer + 5, &msgnum) == 0) {
            if (msgnum <= auth_session.mail_count && !(auth_session.mails[msgnum - 1].marked_as_deleted)) {
                if (pop3_write_line(session, "+OK %llu %s", msgnum, auth_session.mails[msgnum - 1].uid) != 0) {
                    error = 1;
                    break;
                }
            } else {
                if (pop3_write_line(session, "-ERR") != 0) {
                    error = 1;
                    break;
                }
            }
        } else if (strncasecmp(session->buffer, "RETR ", 5) == 0 && get_message_number(session->buffer + 5, &msgnum) == 0) {
            if (msgnum <= auth_session.mail_count && !(auth_session.mails[msgnum - 1].marked_as_deleted)) {
                FILE* mailf = fopen(auth_session.mails[msgnum - 1].filename, "r");
                if (!mailf) {
                    log_msg(&session->log, log_error, "cannot open mail file %s", auth_session.mails[msgnum - 1].filename);
                    if (pop3_write_line(session, "-ERR cannot open message") != 0) {
                        error = 1;
                        break;
                    }
                } else {
                    if (pop3_write_line(session, "+OK") != 0) {
                        error = 1;
                        break;
                    }
                    if (send_pop3_retr_response(session, mailf) != 0) {
                        error = 1;
                        fclose(mailf);
                        log_msg(&session->log, log_error, "cannot send mail file %s", auth_session.mails[msgnum - 1].filename);
                        break;
                    }
                    fclose(mailf);
                    if (pop3_write_line(session, ".") != 0) {
                        error = 1;
                        break;
                    }
                }
            } else {
                if (pop3_write_line(session, "-ERR") != 0) {
                    error = 1;
                    break;
                }
            }
        } else if (strncasecmp(session->buffer, "DELE ", 5) == 0 && get_message_number(session->buffer + 5, &msgnum) == 0) {
            if (msgnum <= auth_session.mail_count && !(auth_session.mails[msgnum - 1].marked_as_deleted)) {
                auth_session.mails[msgnum - 1].marked_as_deleted = 1;
                if (pop3_write_line(session, "+OK") != 0) {
                    error = 1;
                    break;
                }
            } else {
                if (pop3_write_line(session, "-ERR") != 0) {
                    error = 1;
                    break;
                }
            }
        } else {
            if (pop3_write_line(session, "-ERR command not understood") != 0) {
                error = 1;
                break;
            }
        }
    }

    /* UPDATE state */
    if (!error) {
        unsigned long long mails_deleted = 0;
        for (unsigned long long i = 0; i < auth_session.mail_count; i++) {
            if (auth_session.mails[i].marked_as_deleted) {
                unlink(auth_session.mails[i].filename);
                /* ignore errors here as there is nothing we can do */
                mails_deleted++;
            }
        }
        log_msg(&session->log, log_info, "%llu mails deleted in update phase; session ends", mails_deleted);
    }
    end_authorized_session(&auth_session);

    return error;
}

/* Get the remote IP address. Result may be "unknown" but only if inetd mode is
 * used on something that is not a socket. */

void get_remote_ip(const struct sockaddr_storage* addr, socklen_t addr_len,
        char* remote_ip /* must have size INET6_ADDRSTRLEN */)
{
    if (addr_len == 0) {
        strcpy(remote_ip, "unknown");
        return;
    }
    if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6* addr6 = (struct sockaddr_in6 *)addr;
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            struct in_addr ipv4_addr;
            memcpy(&ipv4_addr, &addr6->sin6_addr.s6_addr[12], sizeof(ipv4_addr));
            inet_ntop(AF_INET, &ipv4_addr, remote_ip, INET6_ADDRSTRLEN);
        } else {
            inet_ntop(AF_INET6, &addr6->sin6_addr, remote_ip, INET6_ADDRSTRLEN);
        }
    } else {
        inet_ntop(AF_INET, &(((struct sockaddr_in*)addr)->sin_addr), remote_ip, INET6_ADDRSTRLEN);
    }
}

/* Manage the maximum number of concurrent sessions and impose a delay to
 * authentication requests after an authentication failure occured, to make
 * brute force attacks infeasible */

static time_t clock_monotonic_base;
volatile atomic_int active_sessions_count;
volatile atomic_int last_auth_failure_time;

void sigchld_action(int signum, siginfo_t* si, void* ucontext)
{
    (void)signum;   /* unused */
    (void)si;       /* unused */
    (void)ucontext; /* unused */
    int saved_errno = errno;
    int wstatus;
    while (waitpid(-1, &wstatus, WNOHANG) > 0) {
        int child_exit_status = -1;
        if (WIFEXITED(wstatus))
            child_exit_status = WEXITSTATUS(wstatus);
        if (child_exit_status >= 2) {
            struct timespec tp;
            clock_gettime(CLOCK_MONOTONIC, &tp);
            atomic_store_explicit(&last_auth_failure_time,
                    (int)(tp.tv_sec - clock_monotonic_base), memory_order_relaxed);
        }
        atomic_fetch_sub_explicit(&active_sessions_count, 1, memory_order_relaxed);
    }
    errno = saved_errno;
}

/* Parse the command line */

int get_longlong(const char* s, long long min, long long max, long long* value)
{
    long long x;
    char* p;
    errno = 0;
    x = strtoll(s, &p, 10);
    if (p == optarg || errno == ERANGE || x < min || x > max || *p != '\0') {
        return 1;
    }
    *value = x;
    return 0;
}

int parse_command_line(int argc, char* argv[],
        int* print_version, int* print_help,
        int* inetd,
        const char** interface, int* port,
        int* log_to_syslog, const char** log_file,
        int* max_sessions,
        user_t** users, size_t* user_count,
        const char** tls_cert_file, const char** tls_key_file,
        const char** tls_priorities,
        int* tls_starttls)
{
    enum {
        mpopd_option_version,
        mpopd_option_help,
        mpopd_option_inetd,
        mpopd_option_interface,
        mpopd_option_port,
        mpopd_option_log,
        mpopd_option_max_sessions,
        mpopd_option_auth,
        mpopd_option_maildir,
        mpopd_option_tls_cert_file,
        mpopd_option_tls_key_file,
        mpopd_option_tls_priorities,
        mpopd_option_tls_starttls
    };

    struct option options[] = {
        { "version", no_argument, 0, mpopd_option_version },
        { "help", no_argument, 0, mpopd_option_help },
        { "inetd", no_argument, 0, mpopd_option_inetd },
        { "interface", required_argument, 0, mpopd_option_interface },
        { "port", required_argument, 0, mpopd_option_port },
        { "log", required_argument, 0, mpopd_option_log },
        { "max-sessions", required_argument, 0, mpopd_option_max_sessions },
        { "auth", required_argument, 0, mpopd_option_auth },
        { "maildir", required_argument, 0, mpopd_option_maildir },
        { "tls-cert-file", required_argument, 0, mpopd_option_tls_cert_file },
        { "tls-key-file", required_argument, 0, mpopd_option_tls_key_file },
        { "tls-priorities", required_argument, 0, mpopd_option_tls_priorities },
        { "tls-starttls", no_argument, 0, mpopd_option_tls_starttls },
        { 0, 0, 0, 0 }
    };

    long long tmpval;
    for (;;) {
        int option_index = -1;
        int c = getopt_long(argc, argv, "", options, &option_index);
        if (c == -1)
            break;
        if (optarg && optarg[0] == '\0') {
            fprintf(stderr, "%s: option '--%s' requires non-empty argument\n", argv[0],
                    options[option_index].name);
            return 1;
        }
        switch (c) {
        case mpopd_option_version:
            *print_version = 1;
            break;
        case mpopd_option_help:
            *print_help = 1;
            break;
        case mpopd_option_inetd:
            *inetd = 1;
            break;
        case mpopd_option_interface:
            *interface = optarg;
            break;
        case mpopd_option_port:
            if (get_longlong(optarg, 1, 65535, &tmpval) != 0) {
                fprintf(stderr, "%s: invalid argument to option '--%s'\n", argv[0],
                        options[option_index].name);
                return 1;
            }
            *port = tmpval;
            break;
        case mpopd_option_log:
            if (strcmp(optarg, "none") == 0) {
                *log_to_syslog = 0;
                *log_file = NULL;
            } else if (strcmp(optarg, "syslog") == 0) {
                *log_to_syslog = 1;
                *log_file = NULL;
            } else {
                *log_to_syslog = 0;
                *log_file = optarg;
            }
            break;
        case mpopd_option_max_sessions:
            if (get_longlong(optarg, 1, 1024, &tmpval) != 0) {
                fprintf(stderr, "%s: invalid argument to option '--%s'\n", argv[0],
                        options[option_index].name);
                return 1;
            }
            *max_sessions = tmpval;
            break;
        case mpopd_option_auth:
            {
                char* comma = strchr(optarg, ',');
                char* tmp_user = NULL;
                char* tmp_password = NULL;
                if (!comma) {
                    tmp_user = xstrdup(optarg);
                    tmp_password = password_get("localhost", tmp_user, password_service_pop3, 0, 0);
                    if (!tmp_password) {
                        fprintf(stderr, "%s: cannot get password for (localhost, pop3, %s)\n",
                                argv[0], tmp_user);
                        free(tmp_user);
                        return 1;
                    }
                } else {
                    tmp_user = xstrndup(optarg, comma - optarg);
                    char* errstr = NULL;
                    if (eval(comma + 1, &tmp_password, &errstr) != 0) {
                        fprintf(stderr, "%s: cannot get password: %s\n", argv[0], errstr);
                        free(tmp_user);
                        free(errstr);
                        return 1;
                    }
                }
                if (strlen(tmp_user) < 1 || strlen(tmp_password) < 1) {
                    fprintf(stderr, "%s: empty user and/or password\n", argv[0]);
                    free(tmp_user);
                    free(tmp_password);
                    return 1;
                }
                (*user_count)++;
                *users = xrealloc(*users, *user_count * sizeof(user_t));
                (*users)[*user_count - 1].user = tmp_user;
                (*users)[*user_count - 1].password = tmp_password;
                (*users)[*user_count - 1].maildir = NULL;
            }
            break;
        case mpopd_option_maildir:
            if (*user_count == 0) {
                fprintf(stderr, "%s: option '--%s' requires preceding option '--auth'\n",
                        argv[0], options[option_index].name);
                return 1;
            }
            if ((*users)[*user_count - 1].maildir) {
                fprintf(stderr, "%s: cannot have more than one --maildir option for the same user\n", argv[0]);
                return 1;
            }
            {
                struct stat statbuf;
                if (stat(optarg, &statbuf) != 0 || ((statbuf.st_mode & S_IFMT) != S_IFDIR)) {
                    fprintf(stderr, "%s: %s is not a valid maildir\n", argv[0], optarg);
                    return 1;
                }
            }
            (*users)[*user_count - 1].maildir = xstrdup(optarg);
            break;
        case mpopd_option_tls_cert_file:
            *tls_cert_file = optarg;
            break;
        case mpopd_option_tls_key_file:
            *tls_key_file = optarg;
            break;
        case mpopd_option_tls_priorities:
            *tls_priorities = optarg;
            break;
        case mpopd_option_tls_starttls:
            *tls_starttls = 1;
            break;
        default:
            return 1;
            break;
        }
    }
    if (argc - optind > 0) {
        fprintf(stderr, "%s: too many arguments\n", argv[0]);
        return 1;
    }
    return 0;
}

int main(int argc, char* argv[])
{
    /* Exit status values according to LSB init script recommendations */
    const int exit_ok = 0;
    const int exit_not_running = 3;

    /* Configuration */
    int print_version = 0;
    int print_help = 0;
    int inetd = 0;
    const char* interface = DEFAULT_INTERFACE;
    int port = DEFAULT_PORT;
    int log_to_syslog = 0;
    const char* log_file = NULL;
    int max_sessions = DEFAULT_MAX_SESSIONS;
    user_t* users = NULL;
    size_t user_count = 0;
    const char* tls_cert_file = NULL;
    const char* tls_key_file = NULL;
    const char* tls_priorities = NULL;
    int tls_starttls = 0;
    int ret = exit_ok;

    /* Command line */
    if (parse_command_line(argc, argv,
                &print_version, &print_help,
                &inetd,
                &interface, &port,
                &log_to_syslog, &log_file,
                &max_sessions,
                &users, &user_count,
                &tls_cert_file, &tls_key_file,
                &tls_priorities,
                &tls_starttls) != 0) {
        ret = exit_not_running;
    } else if (print_version) {
        printf("mpopd version %s\n", VERSION);
        printf("Copyright (C) 2027 Martin Lambers.\n"
                "This is free software.  You may redistribute copies of it under the terms of\n"
                "the GNU General Public License <http://www.gnu.org/licenses/gpl.html>.\n"
                "There is NO WARRANTY, to the extent permitted by law.\n");
        return exit_ok;
    } else if (print_help) {
        printf("Usage: mpopd [option...]\n");
        printf("Options:\n");
        printf("  --version       print version\n");
        printf("  --help          print help\n");
        printf("  --inetd         start single POP3 session on stdin/stdout\n");
        printf("  --interface=ip  listen on ip instead of %s\n", DEFAULT_INTERFACE);
        printf("  --port=number   listen on port number instead of %d\n", DEFAULT_PORT);
        printf("  --log=none|syslog|FILE  do not log anything (default)\n");
        printf("                  or log to syslog or log to the given file\n");
        printf("  --max-sessions=N        allow at most N active sessions instead of %d\n", DEFAULT_MAX_SESSIONS);
        printf("  --auth=user[,passwordeval] require authentication with this user name;\n");
        printf("                  the password will be retrieved from the given\n");
        printf("                  passwordeval command or, if none is given, from\n");
        printf("                  the key ring or, if that fails, from a prompt.\n");
        printf("  --maildir=dir   use this maildir as mailbox\n");
        printf("  --tls-cert-file=FILE    TLS certificate in PEM format. Enables TLS.\n");
        printf("  --tls-key-file=FILE     TLS key in PEM format. Required for TLS.\n");
        printf("  --tls-priorities=STRING TLS priority string (optional).\n");
        printf("  --tls-starttls          TLS in STARTTLS mode instead of immediate mode.\n");
        printf("Each pair of --auth and --maildir options defines one POP3 mailbox.\n");
        printf("At least one such pair must be given.\n");
        return exit_ok;
    } else if (user_count == 0) {
        fprintf(stderr, "%s: missing --auth and --maildir option\n", argv[0]);
        ret = exit_not_running;
    } else {
        for (size_t i = 0; i < user_count; i++) {
            if (!users[i].maildir) {
                fprintf(stderr, "%s: missing --maildir option for user %s\n", argv[0], users[i].user);
                ret = exit_not_running;
            }
        }
    }
    if (tls_cert_file || tls_key_file || tls_priorities || tls_starttls) {
#if HAVE_TLS
        if (!tls_cert_file || !tls_key_file) {
            fprintf(stderr, "TLS requires both --tls-cert-file and --tls-key-file.\n");
            ret = exit_not_running;
        }
#else
        fprintf(stderr, "This version of mpopd was built without TLS support.\n");
        ret = exit_not_running;
#endif
    }
    if (ret != exit_ok) {
        for (size_t i = 0; i < user_count; i++) {
            free(users[i].user);
            free(users[i].password);
            free(users[i].maildir);
        }
        free(users);
        return ret;
    }

    /* Initialize clock_monotonic_base for this process and all children.
     * By using a base value at program start, we can subtract that base value
     * from future values and receive a value that will not overflow a signed
     * integer. This allows us to use 32-bit atomic operations on last_auth_failure_time
     * since not all target platforms have 64-bit atomic operations. */
    {
        struct timespec tp;
        clock_gettime(CLOCK_MONOTONIC, &tp);
        clock_monotonic_base = tp.tv_sec;
    }

    /* Do it */
    if (inetd) {
        /* Initialize session */
        pop3_session_t session;
        pop3_session_init(&session, log_to_syslog, log_file, fileno(stdin), fileno(stdout));
        int impose_auth_delay = 1; /* since we cannot keep track of auth failures in inetd mode */
        ret = mpopd_session(&session,
                tls_cert_file, tls_key_file, tls_priorities, tls_starttls,
                users, user_count, impose_auth_delay);
        pop3_session_close(&session);
        /* We are no daemon, so we can just signal error with exit status 1 and success with 0 */
        ret = (ret == 0 ? 0 : 1);
    } else {
        struct sockaddr_storage interface_addr;
        socklen_t interface_addr_len;
        int listen_fd;
        int on = 1;

        /* Set interface */
        memset(&interface_addr, 0, sizeof(interface_addr));
        if (inet_pton(AF_INET6, interface, &((struct sockaddr_in6 *)&interface_addr)->sin6_addr) != 0) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&interface_addr;
            sa6->sin6_family = AF_INET6;
            sa6->sin6_port = htons(port);
            interface_addr_len = sizeof(struct sockaddr_in6);
        } else if (inet_pton(AF_INET, interface, &((struct sockaddr_in *)&interface_addr)->sin_addr) != 0) {
            struct sockaddr_in *sa4 = (struct sockaddr_in *)&interface_addr;
            sa4->sin_family = AF_INET;
            sa4->sin_port = htons(port);
            interface_addr_len = sizeof(struct sockaddr_in);
        } else {
            fprintf(stderr, "%s: invalid interface\n", argv[0]);
            ret = exit_not_running;
            goto exit;
        }

        /* Create and set up listening socket */
        listen_fd = socket(interface_addr.ss_family, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            fprintf(stderr, "%s: cannot create socket: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
            fprintf(stderr, "%s: cannot set socket option: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (bind(listen_fd, (struct sockaddr *)&interface_addr, interface_addr_len) < 0) {
            fprintf(stderr, "%s: cannot bind to %s:%d: %s\n", argv[0], interface, port, strerror(errno));
            ret = exit_not_running;
            goto exit;
        }
        if (listen(listen_fd, max_sessions + 8) < 0) {
            fprintf(stderr, "%s: cannot listen on socket: %s\n", argv[0], strerror(errno));
            ret = exit_not_running;
            goto exit;
        }

        /* Set up signal handling, in part conforming to freedesktop.org modern daemon requirements */
        signal(SIGHUP, SIG_IGN); /* Reloading configuration does not make sense for us */
        signal(SIGTERM, SIG_DFL); /* We can be terminated as long as there is no running session */

        /* Set SIGCHLD signal handler to manage maximum number of active sessions and impose
         * authentication delays in case of authentication failures (to make brute force attacks unfeasible) */
        active_sessions_count = 0;
        last_auth_failure_time = -1; /* did not yet happen */
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_flags = SA_NOCLDSTOP | SA_SIGINFO | SA_RESTART; /* SA_RESTART: restart accept() after SIGCHLD */
        sa.sa_sigaction = sigchld_action;
        sigaction(SIGCHLD, &sa, NULL); /* cannot fail */

        /* Accept connection */
        for (;;) {
            while (atomic_load_explicit(&active_sessions_count, memory_order_relaxed) >= max_sessions) {
                sleep(1);
            }
            struct sockaddr_storage addr;
            socklen_t addr_len = sizeof(addr);
            int conn_fd = accept(listen_fd, (struct sockaddr *)&addr, &addr_len);
            if (conn_fd < 0) {
                if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                    /* resource exhaustion: wait a little before trying again */
                    sleep(1);
                }
                /* simply try again, until SIGTERM ends this process */
                continue;
            }
            net_set_io_timeout(conn_fd, SOCKET_TIMEOUT_SECONDS);
            atomic_fetch_add_explicit(&active_sessions_count, 1, memory_order_relaxed);
            pid_t pid = fork();
            if (pid == 0) {
                /* Child process */
                close(listen_fd);
                int impose_auth_delay = 0;
                if (atomic_load_explicit(&last_auth_failure_time, memory_order_relaxed) >= 0) {
                    struct timespec tp;
                    clock_gettime(CLOCK_MONOTONIC, &tp);
                    int seconds_since_last_auth_failure = (int)(tp.tv_sec - clock_monotonic_base)
                        - atomic_load_explicit(&last_auth_failure_time, memory_order_relaxed);
                    if (seconds_since_last_auth_failure <= AUTH_DELAY_EXPIRATION_SECONDS)
                        impose_auth_delay = 1;
                }
                signal(SIGTERM, SIG_IGN); /* A running session should not be terminated */
                pop3_session_t session;
                pop3_session_init(&session, log_to_syslog, log_file, conn_fd, conn_fd);
                char remote_ip[INET6_ADDRSTRLEN];
                get_remote_ip(&addr, addr_len, remote_ip);
                log_msg(&session.log, log_info, "connection from %s, active sessions %d (max %d), auth_delay=%s",
                        remote_ip, atomic_load_explicit(&active_sessions_count, memory_order_relaxed),
                        max_sessions, impose_auth_delay ? "yes" : "no");
                int ret = mpopd_session(&session,
                        tls_cert_file, tls_key_file, tls_priorities, tls_starttls,
                        users, user_count, impose_auth_delay);
                log_msg(&session.log, log_info, "closing connection");
                pop3_session_close(&session);
                exit(ret);
            } else {
                /* Parent process */
                close(conn_fd);
                if (pid < 0) {
                    atomic_fetch_sub_explicit(&active_sessions_count, 1, memory_order_relaxed);
                    fprintf(stderr, "%s: fork failed: %s\n", argv[0], strerror(errno));
                    ret = exit_not_running;
                    break;
                }
            }
        }
    }

exit:
    for (size_t i = 0; i < user_count; i++) {
        free(users[i].user);
        free(users[i].password);
        free(users[i].maildir);
    }
    free(users);
    return ret;
}

/* Die if memory allocation fails. Note that we only use xalloc() etc
 * during startup; one mpopd is running, out of memory conditions are
 * handled gracefully. */

void xalloc_die(void)
{
    fputs(strerror(ENOMEM), stderr);
    fputc('\n', stderr);
    exit(3);
}
