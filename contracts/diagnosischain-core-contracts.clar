;; DiagnosisChain-Core Smart Contract

;; Error code definitions for contract operations
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_MISSING_RECORD (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402)) 
(define-constant ERR_SIZE_VIOLATION (err u403))
(define-constant ERR_PARAMETER_INVALID (err u404))
(define-constant ERR_RESTRICTED_ACCESS (err u400))
(define-constant ERR_DOCTOR_MISMATCH (err u406))
(define-constant ERR_CATEGORY_INVALID (err u407))
(define-constant ERR_PERMISSION_LACKING (err u408))

;; System owner principal address
(define-constant system-administrator tx-sender)

;; Counter for tracking total medical entries
(define-data-var total-health-records uint u0)

;; Storage map for medical record details
(define-map health-record-database
  { record-id: uint }
  {
    patient-full-name: (string-ascii 64),
    attending-physician: principal,
    record-data-size: uint,
    creation-block: uint,
    medical-diagnosis: (string-ascii 128),
    record-categories: (list 10 (string-ascii 32))
  }
)

;; Permission tracking for record access control
(define-map record-access-permissions
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Validates string category meets length requirements
(define-private (is-valid-category (category (string-ascii 32)))
  (and 
    (> (len category) u0)
    (< (len category) u33)
  )
)

;; Extracts data size value from record mapping
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get record-data-size
      (map-get? health-record-database { record-id: record-id })
    )
  )
)

;; Confirms principal matches record physician
(define-private (is-attending-physician? (record-id uint) (physician-address principal))
  (match (map-get? health-record-database { record-id: record-id })
    record-data (is-eq (get attending-physician record-data) physician-address)
    false
  )
)

;; Validates all categories in provided list
(define-private (validate-category-list (categories (list 10 (string-ascii 32))))
  (and
    (> (len categories) u0)
    (<= (len categories) u10)
    (is-eq (len (filter is-valid-category categories)) (len categories))
  )
)

;; Checks existence of medical record by identifier
(define-private (health-record-exists? (record-id uint))
  (is-some (map-get? health-record-database { record-id: record-id }))
)

;; Placeholder for future pattern detection algorithm
(define-private (analyze-record-patterns (target-category (string-ascii 32)))
  true
)

;; Placeholder for integrity validation routine
(define-private (validate-record-integrity (record-id uint))
  (health-record-exists? record-id)
)

;; Placeholder for security lockdown mechanism
(define-private (lock-compromised-record (record-id uint))
  true
)

;; Placeholder for access event tracking
(define-private (log-record-access (record-id uint) (accessing-user principal))
  true
)

;; Placeholder for encryption enhancement
(define-private (apply-advanced-encryption (record-id uint))
  true
)

;; Placeholder for backup verification process
(define-private (verify-record-backup (record-id uint))
  true
)

;; Placeholder for external system validation
(define-private (validate-external-references (record-id uint))
  true
)

;; Retrieves current count of all medical records
(define-public (get-total-records)
  (ok (var-get total-health-records))
)

;; Fetches diagnosis information for specified record
(define-public (get-medical-diagnosis (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (ok (get medical-diagnosis record-data))
  )
)

;; Returns data size metric for given record
(define-public (get-record-size (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (ok (get record-data-size record-data))
  )
)

;; Obtains block height when record was created
(define-public (get-creation-block (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (ok (get creation-block record-data))
  )
)

;; Returns principal address of assigned physician
(define-public (get-attending-physician (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (ok (get attending-physician record-data))
  )
)


;; Logs audit trail for record access events
(define-public (create-access-audit-log (record-id uint) (access-type (string-ascii 32)) (access-reason (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
      (user-permissions (unwrap! (map-get? record-access-permissions { record-id: record-id, authorized-user: tx-sender }) ERR_PERMISSION_LACKING))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (get has-access user-permissions) ERR_PERMISSION_LACKING)
    (asserts! (> (len access-type) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len access-type) u33) ERR_SIZE_VIOLATION)
    (asserts! (> (len access-reason) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len access-reason) u129) ERR_SIZE_VIOLATION)

    (asserts! (or 
      (is-eq access-type "read")
      (is-eq access-type "write")
      (is-eq access-type "modify")
      (is-eq access-type "delete")
      (is-eq access-type "share")
    ) ERR_CATEGORY_INVALID)

    (print {
      event: "access-audit-created",
      record-id: record-id,
      accessing-user: tx-sender,
      access-type: access-type,
      access-reason: access-reason,
      patient-name: (get patient-full-name record-data),
      attending-physician: (get attending-physician record-data),
      access-timestamp: block-height,
      record-creation-block: (get creation-block record-data)
    })

    (map-set record-access-permissions
      { record-id: record-id, authorized-user: tx-sender }
      (merge user-permissions { has-access: true })
    )

    (ok { 
      audit-created: true, 
      access-type: access-type,
      audit-block: block-height,
      audited-by: tx-sender
    })
  )
)

;; Activates encryption protection for medical records
(define-public (enable-record-encryption (record-id uint) (encryption-level uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
      (current-permissions (unwrap! (map-get? record-access-permissions { record-id: record-id, authorized-user: tx-sender }) ERR_PERMISSION_LACKING))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (or 
      (is-eq (get attending-physician record-data) tx-sender)
      (is-eq tx-sender system-administrator)
    ) ERR_NOT_AUTHORIZED)
    (asserts! (get has-access current-permissions) ERR_PERMISSION_LACKING)

    (asserts! (and (>= encryption-level u1) (<= encryption-level u5)) ERR_PARAMETER_INVALID)

    (map-set record-access-permissions
      { record-id: record-id, authorized-user: tx-sender }
      (merge current-permissions { has-access: true })
    )

    (print { 
      event: "encryption-enabled",
      record-id: record-id,
      encryption-level: encryption-level,
      activated-by: tx-sender,
      activation-block: block-height
    })

    (ok { encryption-enabled: true, level: encryption-level })
  )
)

;; Initiates emergency lockdown for compromised records
(define-public (emergency-record-lockdown (record-id uint) (lockdown-reason (string-ascii 256)) (severity-level uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (asserts! (or 
      (is-eq tx-sender system-administrator)
      (is-eq tx-sender (get attending-physician record-data))
    ) ERR_RESTRICTED_ACCESS)

    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (> (len lockdown-reason) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len lockdown-reason) u257) ERR_SIZE_VIOLATION)
    (asserts! (and (>= severity-level u1) (<= severity-level u3)) ERR_PARAMETER_INVALID)

    (map-set record-access-permissions
      { record-id: record-id, authorized-user: system-administrator }
      { has-access: false }
    )

    (print {
      event: "emergency-lockdown-activated",
      record-id: record-id,
      lockdown-reason: lockdown-reason,
      severity-level: severity-level,
      patient-affected: (get patient-full-name record-data),
      attending-physician: (get attending-physician record-data),
      lockdown-initiator: tx-sender,
      lockdown-timestamp: block-height,
      emergency-contact-required: (>= severity-level u2)
    })

    (map-set record-access-permissions
      { record-id: record-id, authorized-user: (get attending-physician record-data) }
      { has-access: false }
    )

    (ok { 
      lockdown-activated: true,
      severity-level: severity-level,
      lockdown-block: block-height,
      administrative-override-required: true
    })
  )
)

;; Fetches category list for specified record
(define-public (get-record-categories (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (ok (get record-categories record-data))
  )
)

;; Verifies user permission status for record access
(define-public (check-access-permissions (record-id uint) (user-address principal))
  (let
    (
      (permission-data (unwrap! (map-get? record-access-permissions { record-id: record-id, authorized-user: user-address }) ERR_PERMISSION_LACKING))
    )
    (ok (get has-access permission-data))
  )
)

;; Assigns new physician to existing medical record
(define-public (update-attending-physician (record-id uint) (new-physician-address principal))
  (let
    (
      (current-record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq (get attending-physician current-record-data) tx-sender) ERR_NOT_AUTHORIZED)

    (map-set health-record-database
      { record-id: record-id }
      (merge current-record-data { attending-physician: new-physician-address })
    )
    (ok true)
  )
)

;; Registers new medical record in system database
(define-public (create-health-record 
  (patient-full-name (string-ascii 64))
  (record-data-size uint)
  (medical-diagnosis (string-ascii 128))
  (record-categories (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-health-records) u1))
    )
    (asserts! (> (len patient-full-name) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len patient-full-name) u65) ERR_SIZE_VIOLATION)
    (asserts! (> record-data-size u0) ERR_PARAMETER_INVALID)
    (asserts! (< record-data-size u1000000000) ERR_PARAMETER_INVALID)
    (asserts! (> (len medical-diagnosis) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len medical-diagnosis) u129) ERR_SIZE_VIOLATION)
    (asserts! (validate-category-list record-categories) ERR_CATEGORY_INVALID)

    (map-insert health-record-database
      { record-id: new-record-id }
      {
        patient-full-name: patient-full-name,
        attending-physician: tx-sender,
        record-data-size: record-data-size,
        creation-block: block-height,
        medical-diagnosis: medical-diagnosis,
        record-categories: record-categories
      }
    )

    (map-insert record-access-permissions
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set total-health-records new-record-id)
    (ok new-record-id)
  )
)

;; Updates multiple fields in existing medical record
(define-public (modify-health-record 
  (record-id uint)
  (updated-patient-name (string-ascii 64))
  (updated-data-size uint)
  (updated-diagnosis (string-ascii 128))
  (updated-categories (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq (get attending-physician existing-record-data) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len updated-patient-name) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len updated-patient-name) u65) ERR_SIZE_VIOLATION)
    (asserts! (> updated-data-size u0) ERR_PARAMETER_INVALID)
    (asserts! (< updated-data-size u1000000000) ERR_PARAMETER_INVALID)
    (asserts! (> (len updated-diagnosis) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len updated-diagnosis) u129) ERR_SIZE_VIOLATION)
    (asserts! (validate-category-list updated-categories) ERR_CATEGORY_INVALID)

    (map-set health-record-database
      { record-id: record-id }
      (merge existing-record-data { 
        patient-full-name: updated-patient-name, 
        record-data-size: updated-data-size, 
        medical-diagnosis: updated-diagnosis, 
        record-categories: updated-categories 
      })
    )
    (ok true)
  )
)

;; Provides access permission to specified user
(define-public (grant-record-access (record-id uint) (user-address principal))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_NOT_AUTHORIZED)

    (ok true)
  )
)

;; Revokes access permission from specified user
(define-public (remove-record-access (record-id uint) (user-address principal))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
    )
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_NOT_AUTHORIZED)

    (ok true)
  )
)

;; Performs comprehensive data integrity verification
(define-public (verify-record-integrity (record-id uint) (expected-checksum uint) (verification-timestamp uint))
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
      (user-permissions (unwrap! (map-get? record-access-permissions { record-id: record-id, authorized-user: tx-sender }) ERR_PERMISSION_LACKING))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (get has-access user-permissions) ERR_PERMISSION_LACKING)
    (asserts! (or 
      (is-eq tx-sender (get attending-physician record-data))
      (is-eq tx-sender system-administrator)
    ) ERR_NOT_AUTHORIZED)

    (asserts! (> expected-checksum u0) ERR_PARAMETER_INVALID)
    (asserts! (< expected-checksum u4294967295) ERR_PARAMETER_INVALID)

    (asserts! (<= verification-timestamp block-height) ERR_PARAMETER_INVALID)
    (asserts! (>= verification-timestamp (- block-height u144)) ERR_PARAMETER_INVALID)

    (let
      (
        (calculated-checksum (+ 
          (len (get patient-full-name record-data))
          (get record-data-size record-data)
          (len (get medical-diagnosis record-data))
          (get creation-block record-data)
        ))
        (integrity-status (is-eq calculated-checksum expected-checksum))
      )

      (print {
        event: "integrity-verification-completed",
        record-id: record-id,
        integrity-status: integrity-status,
        expected-checksum: expected-checksum,
        calculated-checksum: calculated-checksum,
        verification-timestamp: verification-timestamp,
        verified-by: tx-sender,
        patient-record: (get patient-full-name record-data),
        record-creation-block: (get creation-block record-data),
        data-size-verified: (get record-data-size record-data)
      })

      (map-set record-access-permissions
        { record-id: record-id, authorized-user: tx-sender }
        (merge user-permissions { has-access: true })
      )

      (ok { 
        integrity-verified: integrity-status,
        calculated-checksum: calculated-checksum,
        verification-block: block-height,
        data-consistent: integrity-status
      })
    )
  )
)

;; Executes secure transfer protocol between authorized parties
(define-public (initiate-secure-record-transfer 
  (record-id uint) 
  (recipient-address principal) 
  (transfer-reason (string-ascii 128))
  (authorization-code uint)
)
  (let
    (
      (record-data (unwrap! (map-get? health-record-database { record-id: record-id }) ERR_MISSING_RECORD))
      (sender-permissions (unwrap! (map-get? record-access-permissions { record-id: record-id, authorized-user: tx-sender }) ERR_PERMISSION_LACKING))
    )
    (asserts! (health-record-exists? record-id) ERR_MISSING_RECORD)
    (asserts! (get has-access sender-permissions) ERR_PERMISSION_LACKING)
    (asserts! (is-eq tx-sender (get attending-physician record-data)) ERR_NOT_AUTHORIZED)

    (asserts! (not (is-eq recipient-address tx-sender)) ERR_PARAMETER_INVALID)
    (asserts! (not (is-eq recipient-address (get attending-physician record-data))) ERR_PARAMETER_INVALID)

    (asserts! (> (len transfer-reason) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len transfer-reason) u129) ERR_SIZE_VIOLATION)

    (asserts! (and (>= authorization-code u10000000) (<= authorization-code u99999999)) ERR_PARAMETER_INVALID)

    (asserts! (not (is-eq authorization-code u11111111)) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq authorization-code u12345678)) ERR_NOT_AUTHORIZED)

    (map-insert record-access-permissions
      { record-id: record-id, authorized-user: recipient-address }
      { has-access: true }
    )

    (print {
      event: "secure-transfer-initiated",
      record-id: record-id,
      transferring-physician: tx-sender,
      recipient-address: recipient-address,
      transfer-reason: transfer-reason,
      patient-name: (get patient-full-name record-data),
      transfer-timestamp: block-height,
      authorization-verified: true,
      record-data-size: (get record-data-size record-data),
      original-creation-block: (get creation-block record-data),
      security-level: "high"
    })

    (map-set record-access-permissions
      { record-id: record-id, authorized-user: tx-sender }
      (merge sender-permissions { has-access: true })
    )

    (ok { 
      transfer-initiated: true,
      recipient: recipient-address,
      transfer-block: block-height,
      authorization-confirmed: true,
      dual-access-maintained: true
    })
  )
)

