# MAYAI FRESH TZ — Security Specification & Payload-First TDD

## 1. Data Invariants

1. **Public vs Private Separation**: Only active storefront data (`products`, `categories`, `deliveryZones`, `testimonials`, `settings/business`) is publicly readable. Customer PII (`orders`, `customers`, `wholesaleInquiries`, `contactMessages`, `newsletterSubscribers`) is strictly restricted to verified administrators.
2. **Guest Checkout Safety**: Guests may only `create` an `orders` document with `status == 'Pending'`, `paymentStatus == 'Awaiting WhatsApp Confirmation'`, `stockDeducted == false`, `source == 'web_whatsapp'`, valid referenced `deliveryZoneId` existing in `deliveryZones`, bounded `items` (1..30), and `createdAt == request.time`. Guests cannot `get`, `list`, `update`, or `delete` any order.
3. **No Price/Payment Spoofing as Paid**: Orders created by guests can never declare themselves `Confirmed`, `Delivered`, or `Confirmed Paid`. Manual payment confirmation happens exclusively by an authenticated, email-verified admin.
4. **Admin Verification**: Admin access requires BOTH `request.auth != null` AND `request.auth.token.email_verified == true`, AND either `request.auth.token.email == 'kihindoemanuel2003@gmail.com'` or an existing doc in `/admins/$(request.auth.uid)`.
5. **Immutable Audit Logs**: `inventoryTransactions` and `orders/{orderId}/statusHistory` are append-only by admins; no updates or deletes allowed.
6. **Discount Code Enumeration Guard**: Guests may `get` a single discount document only by exact code when `active == true`; `list` is admin-only.
7. **Temporal Integrity**: `createdAt`, `updatedAt`, `changedAt`, and `subscribedAt` must equal `request.time`.
8. **ID Poisoning & String Sizing**: Every single-doc path variable uses `isValidId(id)` (`^[a-zA-Z0-9_\-]+$`, max 128 chars), and every string/list field has an explicit `.size()` bound.

## 2. The "Dirty Dozen" Attack Payloads (All Must Return `PERMISSION_DENIED`)

1. **Spoofed Admin Email (Unverified)**: `auth = { email: 'kihindoemanuel2003@gmail.com', email_verified: false }` trying to read `/orders`.
2. **Guest Order Read (PII Leak)**: Unauthenticated `get`/`list` on `/orders` or `/customers`.
3. **Guest Order Marked Paid**: Creating `/orders/ord1` with `paymentStatus: "Confirmed Paid"`, `status: "Confirmed"`.
4. **Ghost/Shadow Field Injection**: Creating `/orders/ord2` with extra field `isAdminApproved: true`.
5. **Orphaned Delivery Zone Reference**: Creating `/orders/ord3` with `deliveryZoneId: "non_existent_zone"`.
6. **Timestamp Forgery**: Creating `/orders/ord4` with client-supplied `createdAt` in the past (`2020-01-01`).
7. **Oversized String DoS**: Creating `/contactMessages/msg1` with a 5,000-character `message`.
8. **Invalid Document ID Poisoning**: Creating `/orders/bad$id%20with!symbols`.
9. **Discount Code Scraping**: Unauthenticated `list` query on `/discounts`.
10. **Anonymous Product Tampering**: Unauthenticated `update` on `/products/eggs-tray-30` setting `priceTzs: 1`.
11. **Guest Stock Drain Attack**: Unauthenticated `update` on `/products/eggs-tray-30` setting `stock: 0`.
12. **Self-Assigned Admin Role**: Signed-in non-admin creating `/admins/{uid}` with `role: "owner"`.
