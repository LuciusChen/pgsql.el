;;; pgsql-live-test.el --- PostgreSQL live tests for pgsql.el -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Lucius Chen
;; SPDX-License-Identifier: GPL-3.0-or-later

;;; Commentary:

;; Live PostgreSQL tests.  Set PGSQL_TEST_HOST, PGSQL_TEST_PORT,
;; PGSQL_TEST_USER, PGSQL_TEST_PASSWORD, and PGSQL_TEST_DATABASE before
;; running this file.  PGSQL_TEST_SSLMODE is optional and defaults to prefer.

;;; Code:

(require 'ert)
(require 'gnutls)
(require 'pgsql)
(require 'timer)

(defun pgsql-live-test--configuration ()
  "Return connection arguments from the PGSQL_TEST_* environment.
Skip the current test when required live-test configuration is absent."
  (let ((host (getenv "PGSQL_TEST_HOST"))
        (port-text (getenv "PGSQL_TEST_PORT"))
        (user (getenv "PGSQL_TEST_USER"))
        (password (getenv "PGSQL_TEST_PASSWORD"))
        (database (getenv "PGSQL_TEST_DATABASE"))
        (sslmode-text (getenv "PGSQL_TEST_SSLMODE")))
    (unless (and host port-text user password database)
      (ert-skip
       "Set PGSQL_TEST_HOST, PORT, USER, PASSWORD, and DATABASE for live tests"))
    (unless (string-match-p "\\`[0-9]+\\'" port-text)
      (ert-fail "PGSQL_TEST_PORT must be a decimal port number"))
    (let ((port (string-to-number port-text))
          (sslmode (if sslmode-text
                       (intern (downcase sslmode-text))
                     'prefer)))
      (unless (and (> port 0) (<= port 65535))
        (ert-fail "PGSQL_TEST_PORT must be between 1 and 65535"))
      (list :host host
            :port port
            :user user
            :password password
            :database database
            :sslmode sslmode
            :connect-timeout 10
            :read-timeout 10
            :application-name "pgsql-live-test"))))

(defmacro pgsql-live-test--with-connection (connection &rest body)
  "Bind CONNECTION to a live PostgreSQL connection while running BODY."
  (declare (indent 1) (debug (symbolp body)))
  `(let ((,connection
          (apply #'pgsql-connect (pgsql-live-test--configuration))))
     (unwind-protect
         (progn ,@body)
       (pgsql-disconnect ,connection))))

(defun pgsql-live-test--tls-settings ()
  "Return the CA, valid host, and invalid host for TLS live tests."
  (let ((ca (getenv "PGSQL_TEST_TLS_CA"))
        (host (getenv "PGSQL_TEST_TLS_HOST"))
        (wrong-host (getenv "PGSQL_TEST_TLS_WRONG_HOST")))
    (unless (and ca host wrong-host)
      (ert-skip
       "Set PGSQL_TEST_TLS_CA, TLS_HOST, and TLS_WRONG_HOST for TLS tests"))
    (unless (file-readable-p ca)
      (ert-fail "PGSQL_TEST_TLS_CA must name a readable CA certificate"))
    (list ca host wrong-host)))

(defun pgsql-live-test--tls-configuration (host sslmode)
  "Return live connection arguments for HOST using SSLMODE."
  (let ((configuration (pgsql-live-test--configuration)))
    (setq configuration (plist-put configuration :host host)
          configuration (plist-put configuration :sslmode sslmode))
    configuration))

(defun pgsql-live-test--single-row (result)
  "Return RESULT's sole row, failing when its shape is different."
  (let ((rows (pgsql-result-rows result)))
    (unless (= (length rows) 1)
      (ert-fail (format "Expected one PostgreSQL row, got %S" rows)))
    (car rows)))

(ert-deftest pgsql-live-test-connects-with-scram-credentials ()
  :tags '(:live)
  "Connect to a server configured for SCRAM-SHA-256 password authentication."
  (let ((finish (symbol-function 'pgsql--scram-finish))
        verified)
    (cl-letf (((symbol-function 'pgsql--scram-finish)
               (lambda (state final)
                 (prog1 (funcall finish state final)
                   (setq verified t)))))
      (pgsql-live-test--with-connection connection
        (should verified)
        (should (pgsql-live-p connection))
        (should-not (pgsql-busy-p connection))
        (should (eq (pgsql-transaction-status connection) 'idle))
        (should (equal (pgsql-parameter connection "client_encoding") "UTF8"))))))

(ert-deftest pgsql-live-test-scram-prepares-non-ascii-passwords ()
  :tags '(:live)
  "Authenticate with a password whose SASLprep form differs from its input."
  (let* ((role (format "pgsql_saslprep_live_%d_%d"
                       (emacs-pid) (random 1000000000)))
         (password "space\u00a0password")
         (configuration (pgsql-live-test--configuration))
         (admin (apply #'pgsql-connect configuration))
         connection
         created-role-p)
    (unwind-protect
        (progn
          (pgsql-exec admin
                      (format "CREATE ROLE %s LOGIN PASSWORD %s"
                              (pgsql-escape-identifier role)
                              (pgsql-escape-literal password)))
          (setq created-role-p t)
          (setq configuration (plist-put configuration :user role)
                configuration (plist-put configuration :password password)
                connection (apply #'pgsql-connect configuration))
          (should (equal (pgsql-result-rows
                          (pgsql-exec connection "SELECT current_user"))
                         `((,role))))
          (should (pgsql-live-p connection)))
      (when connection
        (pgsql-disconnect connection))
      (when (and created-role-p (pgsql-live-p admin))
        (pgsql-exec admin
                    (format "DROP ROLE %s"
                            (pgsql-escape-identifier role))))
      (pgsql-disconnect admin))))

(ert-deftest pgsql-live-test-empty-parameter-status-values-keep-session-live ()
  :tags '(:live)
  "Empty startup and runtime ParameterStatus values should be valid."
  (let ((connection
         (apply #'pgsql-connect
                (plist-put (pgsql-live-test--configuration)
                           :application-name ""))))
    (unwind-protect
        (progn
          (should (equal (pgsql-parameter connection "application_name") ""))
          (pgsql-exec connection "SET application_name TO ''")
          (should (equal (pgsql-parameter connection "application_name") ""))
          (should (equal (pgsql-result-rows
                          (pgsql-exec connection "SELECT 1::int4"))
                         '((1))))
          (should (pgsql-live-p connection)))
      (pgsql-disconnect connection))))

(ert-deftest pgsql-live-test-tls-require-negotiates-encryption ()
  :tags '(:live :tls-live)
  "SSL mode require should connect to a real TLS-enabled server."
  (pcase-let ((`(,_ca ,host ,_wrong-host)
               (pgsql-live-test--tls-settings)))
    (let ((connection
           (apply #'pgsql-connect
                  (pgsql-live-test--tls-configuration host 'require))))
      (unwind-protect
          (should (equal (pgsql-result-rows
                          (pgsql-exec
                           connection
                           "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"))
                         '((t))))
        (pgsql-disconnect connection)))))

(ert-deftest pgsql-live-test-tls-verify-full-accepts-valid-hostname ()
  :tags '(:live :tls-live)
  "SSL mode verify-full should accept a trusted matching hostname."
  (pcase-let ((`(,ca ,host ,_wrong-host)
               (pgsql-live-test--tls-settings)))
    (let* ((gnutls-trustfiles (list ca))
           (connection
            (apply #'pgsql-connect
                   (pgsql-live-test--tls-configuration
                    host 'verify-full))))
      (unwind-protect
          (should (equal (pgsql-result-rows
                          (pgsql-exec connection "SELECT 2::int4"))
                         '((2))))
        (pgsql-disconnect connection)))))

(ert-deftest pgsql-live-test-tls-verify-full-rejects-wrong-hostname ()
  :tags '(:live :tls-live)
  "SSL mode verify-full should reject a trusted certificate for another host."
  (pcase-let ((`(,ca ,_host ,wrong-host)
               (pgsql-live-test--tls-settings)))
    (let ((probe
           (apply #'pgsql-connect
                  (pgsql-live-test--tls-configuration
                   wrong-host 'require))))
      (unwind-protect
          (should (pgsql-live-p probe))
        (pgsql-disconnect probe)))
    (let ((gnutls-trustfiles (list ca)))
      (should-error
       (apply #'pgsql-connect
              (pgsql-live-test--tls-configuration
               wrong-host 'verify-full))
       :type 'pgsql-connection-error))))

(ert-deftest pgsql-live-test-simple-query-and-unicode ()
  :tags '(:live)
  "Return typed scalar and Unicode values through the simple-query path."
  (pgsql-live-test--with-connection connection
    (let* ((text "你好，\r\nPostgreSQL ✓")
           (result
            (pgsql-exec
             connection
             (format "SELECT 42::int4 AS answer, %s::text AS greeting"
                     (pgsql-escape-literal text)))))
      (should (equal (mapcar #'pgsql-column-name
                             (pgsql-result-columns result))
                     '("answer" "greeting")))
      (should (equal (pgsql-result-rows result) `((42 ,text))))
      (should (equal (pgsql-result-command-tag result) "SELECT 1"))
      (should (= (pgsql-result-affected-rows result) 1)))))

(ert-deftest pgsql-live-test-prepared-scalar-null-false-and-array ()
  :tags '(:live)
  "Keep scalar, SQL NULL, false, array, and Unicode parameters distinct."
  (pgsql-live-test--with-connection connection
    (should
     (equal
      (pgsql-result-rows
       (pgsql-exec-params
        connection "SELECT pg_typeof($1)::text, $1"
        (list (cons 42 "int4"))))
      '(("integer" 42))))
    (let* ((text "参数✓")
           (array (vector 1 2 pgsql-null 4))
           (result
            (pgsql-exec-params
             connection
             "SELECT $1::int4, $2::text, $3::text, $4::boolean, $5::int4[]"
             (list (cons 42 "int4")
                   (cons text "text")
                   (cons pgsql-null "text")
                   (cons nil "bool")
                   (cons array "int4[]"))))
           (row (pgsql-live-test--single-row result)))
      (should (= (nth 0 row) 42))
      (should (equal (nth 1 row) text))
      (should (pgsql-null-p (nth 2 row)))
      (should-not (nth 3 row))
      (should-not (pgsql-null-p (nth 3 row)))
      (should (equal (nth 4 row) array)))))

(ert-deftest pgsql-live-test-exact-and-session-dependent-codecs ()
  :tags '(:live)
  "Preserve numeric, bytea, and legal non-ISO temporal server values."
  (pgsql-live-test--with-connection connection
    (let* ((numeric "12345678901234567890.12345678901234567890")
           (bytes (unibyte-string 0 #xff ?\\ ?A)))
      (should
       (equal
        (pgsql-result-rows
         (pgsql-exec connection (format "SELECT %s::numeric" numeric)))
        `((,numeric))))
      (should
       (equal
        (pgsql-result-rows
         (pgsql-exec-params connection "SELECT $1"
                            (list (cons bytes "bytea"))))
        `((,bytes))))
      (pgsql-exec connection "SET bytea_output TO escape")
      (should
       (equal
        (pgsql-result-rows
         (pgsql-exec connection "SELECT decode('00ff5c41', 'hex')"))
        `((,bytes))))
      (pgsql-exec connection "SET DateStyle TO SQL, DMY")
      (should
       (equal
        (pgsql-result-rows
         (pgsql-exec connection
                     "SELECT DATE '2026-07-17', 'infinity'::timestamp"))
        '(("17/07/2026" "infinity"))))
      (should (pgsql-live-p connection)))))

(ert-deftest pgsql-live-test-ready-for-query-transaction-states ()
  :tags '(:live)
  "Track ReadyForQuery I, T, and E and reuse the connection after rollback."
  (pgsql-live-test--with-connection connection
    (should (eq (pgsql-transaction-status connection) 'idle))
    (let* ((error-value
            (should-error
             (pgsql-exec connection "SELECT 'not-an-integer'::integer")
             :type 'pgsql-server-error))
           (fields (pgsql-error-fields error-value)))
      (should (equal (plist-get fields :sqlstate) "22P02")))
    (should (eq (pgsql-transaction-status connection) 'idle))
    (should-not (pgsql-busy-p connection))
    (pgsql-exec connection "BEGIN")
    (should (eq (pgsql-transaction-status connection) 'in-transaction))
    (let* ((error-value
            (should-error (pgsql-exec connection "SELECT 1 / 0")
                          :type 'pgsql-server-error))
           (fields (pgsql-error-fields error-value)))
      (should (equal (plist-get fields :sqlstate) "22012")))
    (should (eq (pgsql-transaction-status connection) 'failed-transaction))
    (pgsql-exec connection "ROLLBACK")
    (should (eq (pgsql-transaction-status connection) 'idle))
    (should (equal (pgsql-result-rows
                    (pgsql-exec connection "SELECT 7::int4"))
                   '((7))))
    (should (pgsql-live-p connection))))

(ert-deftest pgsql-live-test-cancel-keeps-connection-reusable ()
  :tags '(:live)
  "Cancel pg_sleep over a second connection, then reuse the original one."
  (pgsql-live-test--with-connection connection
    (let (cancel-result cancel-error timer)
      (unwind-protect
          (progn
            (setq timer
                  (run-at-time
                   0.2 nil
                   (lambda ()
                     (condition-case error-value
                         (setq cancel-result (pgsql-cancel connection))
                       (error
                        (setq cancel-error error-value))))))
            (let* ((error-value
                    (should-error
                     (pgsql-exec connection "SELECT pg_sleep(5)")
                     :type 'pgsql-server-error))
                   (fields (pgsql-error-fields error-value)))
              (should (equal (plist-get fields :sqlstate) "57014")))
            (when cancel-error
              (ert-fail
               (format "Cancellation request failed: %s"
                       (error-message-string cancel-error))))
            (should cancel-result)
            (should-not (pgsql-busy-p connection))
            (should (eq (pgsql-transaction-status connection) 'idle))
            (should (equal (pgsql-result-rows
                            (pgsql-exec connection "SELECT 9::int4"))
                           '((9))))
            (should (pgsql-live-p connection)))
        (when timer
          (cancel-timer timer))))))

(ert-deftest pgsql-live-test-read-timeout-cancels-the-statement ()
  :tags '(:live)
  "A read timeout should cancel the statement and keep the session usable."
  (pgsql-live-test--with-connection connection
    (pgsql-exec connection "CREATE TEMPORARY TABLE pgsql_timeout_probe (n int4)")
    (pgsql-exec connection "INSERT INTO pgsql_timeout_probe VALUES (0)")
    (pgsql-set-read-timeout connection 1)
    (should-error
     (pgsql-exec connection
                 "UPDATE pgsql_timeout_probe SET n = n + 1 WHERE pg_sleep(3) IS NOT NULL")
     :type 'pgsql-timeout)
    (should-not (pgsql-busy-p connection))
    (should (eq (pgsql-transaction-status connection) 'idle))
    ;; Closing the connection instead would have let the update commit.
    (should (equal (pgsql-result-rows
                    (pgsql-exec connection "SELECT n FROM pgsql_timeout_probe"))
                   '((0))))
    (should (pgsql-live-p connection))))

(ert-deftest pgsql-live-test-keyboard-quit-cancels-and-keeps-session-reusable ()
  :tags '(:live)
  "A real keyboard quit should drain cancellation before returning control."
  (pgsql-live-test--with-connection connection
    (let (caught timer)
      (unwind-protect
          (progn
            (setq timer (run-at-time 0.2 nil #'keyboard-quit))
            (condition-case nil
                (pgsql-exec connection "SELECT pg_sleep(5)")
              (quit (setq caught t)))
            (should caught)
            (should-not (pgsql-busy-p connection))
            (should (eq (pgsql-transaction-status connection) 'idle))
            (should (equal (pgsql-result-rows
                            (pgsql-exec connection "SELECT 10::int4"))
                           '((10))))
            (should (pgsql-live-p connection)))
        (when timer
          (cancel-timer timer))))))

(defun pgsql-live-test--await (predicate)
  "Process input and timers until PREDICATE is non-nil, for at most 10 seconds."
  (let ((deadline (+ (float-time) 10)))
    (while (not (funcall predicate))
      (when (> (float-time) deadline)
        (ert-fail "Timed out waiting for an asynchronous request"))
      (accept-process-output nil 0.05))))

(ert-deftest pgsql-live-test-async-requests-return-before-the-server-answers ()
  :tags '(:live)
  "Asynchronous requests should return at once and leave timers running."
  (pgsql-live-test--with-connection connection
    (let (outcome timer-saw-pending)
      (should-not
       (pgsql-exec-params-async
        connection "SELECT $1::int4[] FROM pg_sleep(0.5)"
        (list (cons [5 7] "_int4"))
        (lambda (result error) (setq outcome (list result error)))))
      (should (pgsql-busy-p connection))
      (run-at-time 0.1 nil
                   (lambda ()
                     (setq timer-saw-pending (pgsql-busy-p connection))))
      (pgsql-live-test--await (lambda () outcome))
      (should timer-saw-pending)
      (should-not (cadr outcome))
      (should (equal (pgsql-result-rows (car outcome)) '(([5 7]))))
      (setq outcome nil)
      (pgsql-exec-async connection "SELECT 12::int4"
                        (lambda (result error) (setq outcome (list result error))))
      (pgsql-live-test--await (lambda () outcome))
      (should (equal (pgsql-result-rows (car outcome)) '((12))))
      (should (equal (pgsql-result-rows
                      (pgsql-exec connection "SELECT 13::int4"))
                     '((13))))
      (should (pgsql-live-p connection)))))

(ert-deftest pgsql-live-test-async-cancel-reports-the-server-verdict ()
  :tags '(:live)
  "Cancelling an asynchronous request should finish it with the server error."
  (pgsql-live-test--with-connection connection
    (let (outcome)
      (pgsql-exec-async connection "SELECT pg_sleep(30)"
                        (lambda (result error) (setq outcome (list result error))))
      ;; A cancel that arrives before execution starts would be ignored.
      (sleep-for 0.2)
      (should (pgsql-cancel connection))
      (pgsql-live-test--await (lambda () outcome))
      (should-not (car outcome))
      (should (equal (plist-get (pgsql-error-fields (cadr outcome)) :sqlstate)
                     "57014"))
      (should-not (pgsql-busy-p connection))
      (should (eq (pgsql-transaction-status connection) 'idle))
      (should (equal (pgsql-result-rows
                      (pgsql-exec connection "SELECT 14::int4"))
                     '((14))))
      (should (pgsql-live-p connection)))))

(ert-deftest pgsql-live-test-stream-query-rows ()
  :tags '(:live)
  "A streamed statement delivers the same columns and values as an ordinary one."
  (pgsql-live-test--with-connection connection
    (dolist (sql '("SELECT n, n=2 AS flag, NULL::text FROM generate_series(1, 5) n"
                   "SELECT 1 AS n WHERE false"))
      (let ((expected (pgsql-exec connection sql)) rows outcome)
        (pgsql-exec-rows-async
         connection sql
         (lambda (batch)
           (should (equal (pgsql-result-columns batch) (pgsql-result-columns expected)))
           (setq rows (nconc rows (pgsql-result-rows batch))))
         (lambda (result error) (setq outcome (list result error))))
        (pgsql-live-test--await (lambda () outcome))
        (should-not (cadr outcome))
        (should (equal rows (pgsql-result-rows expected)))
        (should-not (pgsql-result-rows (car outcome)))
        (should (equal (pgsql-result-columns (car outcome)) (pgsql-result-columns expected)))))))

(ert-deftest pgsql-live-test-copy-out-streams-rows-and-cancels ()
  :tags '(:live)
  "COPY TO STDOUT should stream rows, and a failing function should cancel it.
The connection stays reusable after the cancelled COPY."
  (pgsql-live-test--with-connection connection
    (let (rows outcome)
      (pgsql-copy-out-async
       connection
       "COPY (SELECT g, 'é' || g FROM generate_series(1, 3) g) TO STDOUT (FORMAT csv)"
       (lambda (batch) (setq rows (append rows batch)))
       (lambda (result error) (setq outcome (list result error))))
      (pgsql-live-test--await (lambda () outcome))
      (should-not (cadr outcome))
      (should (equal (pgsql-result-command-tag (car outcome)) "COPY 3"))
      (should (equal (mapcar (lambda (row) (decode-coding-string row 'utf-8)) rows)
                     '("1,é1\n" "2,é2\n" "3,é3\n")))
      (let ((batches 0))
        (setq outcome nil)
        ;; Uncancelled, this COPY would run for 100 seconds.
        (pgsql-copy-out-async
         connection
         "COPY (SELECT g, pg_sleep(0.001) FROM generate_series(1, 100000) g) TO STDOUT"
         (lambda (_batch)
           (setq batches (1+ batches))
           (error "Disk full"))
         (lambda (result error) (setq outcome (list result error))))
        (pgsql-live-test--await (lambda () outcome))
        (should (= batches 1))
        (should (equal outcome '(nil (error "Disk full")))))
      (should-not (pgsql-busy-p connection))
      (should (equal (pgsql-result-rows
                      (pgsql-exec connection "SELECT 15::int4"))
                     '((15))))
      (should (pgsql-live-p connection)))))

(ert-deftest pgsql-live-test-copy-out-function-may-wait ()
  :tags '(:live)
  "A COPY function that waits for output should get every row once, in order.
It waits on its first batch until the COPY has ended; the callback still
follows the function's last call."
  (pgsql-live-test--with-connection connection
    (let ((depth 0) (deepest 0) (next 1) (count 0) outcome)
      (pgsql-copy-out-async
       connection "COPY (SELECT g FROM generate_series(1, 20000) g) TO STDOUT"
       (lambda (batch)
         (setq depth (1+ depth)
               deepest (max deepest depth))
         (unwind-protect
             (progn
               (when (= next 1)
                 ;; Wait until the COPY has ended, as a slow write might,
                 ;; and let its completion run meanwhile.
                 (with-timeout (10 (ert-fail "The COPY did not end"))
                   (while (pgsql-busy-p connection)
                     (accept-process-output nil 0.05)))
                 (accept-process-output nil 0.05))
               (dolist (row batch)
                 (setq count (1+ count))
                 (when (equal row (format "%d\n" next))
                   (setq next (1+ next)))))
           (setq depth (1- depth))))
       (lambda (result error)
         (setq outcome (list result error depth))))
      (pgsql-live-test--await (lambda () outcome))
      (should-not (cadr outcome))
      (should (equal (pgsql-result-command-tag (car outcome)) "COPY 20000"))
      (should (= deepest 1))
      (should (= (nth 2 outcome) 0))
      (should (= count 20000))
      (should (= next 20001)))))

(provide 'pgsql-live-test)
;;; pgsql-live-test.el ends here
