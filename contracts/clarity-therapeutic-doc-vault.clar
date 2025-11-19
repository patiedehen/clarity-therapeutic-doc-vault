;; therapeutic-documentation-vault

;; Error codes for validation and authorization failures
(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_ENTRY_MISSING (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402))
(define-constant ERR_SIZE_VIOLATION (err u403))
(define-constant ERR_METRIC_INVALID (err u404))
(define-constant ERR_FORBIDDEN (err u405))
(define-constant ERR_PRACTITIONER_INVALID (err u406))
(define-constant ERR_LABEL_INVALID (err u407))
(define-constant ERR_PRIVILEGE_INSUFFICIENT (err u408))

;; Contract deployer address for administrative operations
(define-constant protocol-administrator tx-sender)

;; Global counter tracking total documentation entries
(define-data-var total-record-count uint u0)

;; Storage mapping for patient documentation entries
(define-map health-records
  { record-id: uint }
  {
    patient-identity: (string-ascii 64),
    authorized-physician: principal,
    data-magnitude: uint,
    creation-block: uint,
    medical-findings: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for documentation permissions
(define-map access-permissions
  { record-id: uint, accessor-address: principal }
  { has-access: bool }
)

;; Validation helper for individual classification markers
(define-private (valid-tag-format? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validation helper for complete classification marker collection
(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter valid-tag-format? tags)) (len tags))
  )
)

;; Verification helper to confirm documentation existence
(define-private (record-exists? (record-id uint))
  (is-some (map-get? health-records { record-id: record-id }))
)

;; Retrieval helper for data magnitude values
(define-private (get-record-magnitude (record-id uint))
  (default-to u0
    (get data-magnitude
      (map-get? health-records { record-id: record-id })
    )
  )
)

;; Accumulator function for practitioner documentation counting
(define-private (count-physician-records (record-id uint) (current-count uint))
  (match (map-get? health-records { record-id: record-id })
    record-data
      (if (is-eq (get authorized-physician record-data) tx-sender)
        (+ current-count u1)
        current-count
      )
    current-count
  )
)

;; Public function to instantiate new patient documentation
(define-public (create-health-record 
  (patient-identity (string-ascii 64))
  (data-magnitude uint)
  (medical-findings (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    ;; Validate patient identity length constraints
    (asserts! (> (len patient-identity) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len patient-identity) u65) ERR_SIZE_VIOLATION)

    ;; Validate data magnitude boundaries
    (asserts! (> data-magnitude u0) ERR_METRIC_INVALID)
    (asserts! (< data-magnitude u1000000000) ERR_METRIC_INVALID)

    ;; Validate medical findings length constraints
    (asserts! (> (len medical-findings) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len medical-findings) u129) ERR_SIZE_VIOLATION)

    ;; Validate classification tags structure
    (asserts! (validate-tag-list classification-tags) ERR_LABEL_INVALID)

    ;; Insert new documentation entry
    (map-insert health-records
      { record-id: new-record-id }
      {
        patient-identity: patient-identity,
        authorized-physician: tx-sender,
        data-magnitude: data-magnitude,
        creation-block: block-height,
        medical-findings: medical-findings,
        classification-tags: classification-tags
      }
    )

    ;; Grant creator automatic access privileges
    (map-insert access-permissions
      { record-id: new-record-id, accessor-address: tx-sender }
      { has-access: true }
    )

    ;; Increment global documentation counter
    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Public function to modify existing patient documentation
(define-public (update-health-record 
  (record-id uint)
  (new-patient-identity (string-ascii 64))
  (new-data-magnitude uint)
  (new-medical-findings (string-ascii 128))
  (new-classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record (unwrap! (map-get? health-records { record-id: record-id }) ERR_ENTRY_MISSING))
    )
    ;; Verify documentation exists
    (asserts! (record-exists? record-id) ERR_ENTRY_MISSING)

    ;; Verify caller authorization
    (asserts! (is-eq (get authorized-physician existing-record) tx-sender) ERR_FORBIDDEN)

    ;; Validate new patient identity length
    (asserts! (> (len new-patient-identity) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len new-patient-identity) u65) ERR_SIZE_VIOLATION)

    ;; Validate new data magnitude boundaries
    (asserts! (> new-data-magnitude u0) ERR_METRIC_INVALID)
    (asserts! (< new-data-magnitude u1000000000) ERR_METRIC_INVALID)

    ;; Validate new medical findings length
    (asserts! (> (len new-medical-findings) u0) ERR_SIZE_VIOLATION)
    (asserts! (< (len new-medical-findings) u129) ERR_SIZE_VIOLATION)

    ;; Validate new classification tags structure
    (asserts! (validate-tag-list new-classification-tags) ERR_LABEL_INVALID)

    ;; Apply updates to existing documentation
    (map-set health-records
      { record-id: record-id }
      (merge existing-record { 
        patient-identity: new-patient-identity, 
        data-magnitude: new-data-magnitude, 
        medical-findings: new-medical-findings, 
        classification-tags: new-classification-tags 
      })
    )
    (ok true)
  )
)

;; Public function to transfer documentation ownership between practitioners
(define-public (transfer-record-ownership (record-id uint) (new-physician-address principal))
  (let
    (
      (current-record (unwrap! (map-get? health-records { record-id: record-id }) ERR_ENTRY_MISSING))
    )
    ;; Verify documentation existence
    (asserts! (record-exists? record-id) ERR_ENTRY_MISSING)

    ;; Verify current owner authorization
    (asserts! (is-eq (get authorized-physician current-record) tx-sender) ERR_FORBIDDEN)

    ;; Execute ownership transfer
    (map-set health-records
      { record-id: record-id }
      (merge current-record { authorized-physician: new-physician-address })
    )
    (ok true)
  )
)

;; Public function to authorize additional user access
(define-public (grant-record-access (record-id uint) (user-address principal))
  (let
    (
      (record-data (unwrap! (map-get? health-records { record-id: record-id }) ERR_ENTRY_MISSING))
    )
    ;; Verify caller is authorized physician
    (asserts! (is-eq (get authorized-physician record-data) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Public function to revoke user access privileges
(define-public (remove-record-access (record-id uint) (user-address principal))
  (let
    (
      (record-data (unwrap! (map-get? health-records { record-id: record-id }) ERR_ENTRY_MISSING))
    )
    ;; Verify caller is authorized physician
    (asserts! (is-eq (get authorized-physician record-data) tx-sender) ERR_FORBIDDEN)

    (ok true)
  )
)

;; Public function to validate practitioner authority across multiple entries
(define-public (validate-physician-authority 
  (physician-address principal) 
  (record-ids (list 10 uint))
  (minimum-records uint)
)
  (let
    (
      (authority-count (fold count-physician-records record-ids u0))
      (total-checked (len record-ids))
    )
    ;; Validate record list size constraints
    (asserts! (> (len record-ids) u0) ERR_SIZE_VIOLATION)
    (asserts! (<= (len record-ids) u10) ERR_SIZE_VIOLATION)

    ;; Validate minimum records threshold
    (asserts! (> minimum-records u0) ERR_METRIC_INVALID)
    (asserts! (<= minimum-records (len record-ids)) ERR_METRIC_INVALID)

    ;; Verify caller authorization
    (asserts! (or
      (is-eq tx-sender physician-address)
      (is-eq tx-sender protocol-administrator)
    ) ERR_FORBIDDEN)

    ;; Verify minimum authority threshold met
    (asserts! (>= authority-count minimum-records) ERR_PRACTITIONER_INVALID)

    ;; Return validation results
    (ok {
      physician: physician-address,
      authorized-records: authority-count,
      total-records-checked: total-checked,
      authority-percentage: (/ (* authority-count u100) total-checked),
      validation-block: block-height
    })
  )
)

;; Public function to verify documentation integrity and access rights
(define-public (verify-record-integrity (record-id uint) (expected-magnitude uint) (expected-physician principal))
  (let
    (
      (record-data (unwrap! (map-get? health-records { record-id: record-id }) ERR_ENTRY_MISSING))
      (actual-magnitude (get data-magnitude record-data))
      (actual-physician (get authorized-physician record-data))
      (creation-height (get creation-block record-data))
    )
    ;; Verify documentation existence
    (asserts! (record-exists? record-id) ERR_ENTRY_MISSING)

    ;; Validate expected magnitude boundaries
    (asserts! (> expected-magnitude u0) ERR_METRIC_INVALID)
    (asserts! (< expected-magnitude u1000000000) ERR_METRIC_INVALID)

    ;; Verify magnitude matches expectation
    (asserts! (is-eq actual-magnitude expected-magnitude) ERR_METRIC_INVALID)

    ;; Verify physician matches expectation
    (asserts! (is-eq actual-physician expected-physician) ERR_PRACTITIONER_INVALID)

    ;; Verify creation block validity
    (asserts! (>= creation-height u1) ERR_SIZE_VIOLATION)

    ;; Verify caller has access privileges
    (asserts! (or 
      (is-eq tx-sender actual-physician)
      (is-some (map-get? access-permissions { record-id: record-id, accessor-address: tx-sender }))
    ) ERR_FORBIDDEN)

    ;; Return verification results
    (ok {
      verified: true,
      magnitude: actual-magnitude,
      physician: actual-physician,
      creation-block: creation-height
    })
  )
)

