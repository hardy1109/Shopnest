# ShopNest Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants

1. **Identity & Verification Gate**: All user-authored writes require `request.auth != null && request.auth.token.email_verified == true`.
2. **No Self-Assigned Roles**: Users creating `/users/{userId}` must set `role == 'customer'` unless `isAdmin()` is true; users cannot escalate `role` to `'admin'` on update.
3. **PII Isolation**: Email addresses live exclusively inside `/users/{userId}/private/info` and are strictly restricted to the owning user (`request.auth.uid == userId`) or `isAdmin()`.
4. **Review Authorship & Rating Bounds**: Every document in `/reviews/{reviewId}` must have `userId == request.auth.uid`, integer `rating` in `[1, 5]`, `title` length `2..100`, `comment` length `5..1000`, and valid IDs matching `^[a-zA-Z0-9_-]+$`.
5. **Verified Purchase Integrity**: Setting `verifiedPurchase: true` on `/reviews/{reviewId}` is permitted ONLY when `/users/{uid}/purchases/{productId}` exists in Firestore.
6. **Temporal Integrity & Immutability**: `createdAt` and `updatedAt` must equal `request.time` on create; `createdAt`, `userId`, `productId`, and `id` are immutable on update.
7. **Strict Key Allowlists**: Every `create` checks `hasAll` + `hasOnly`, and every `update` uses `affectedKeys().hasOnly(...)` inside action-based gates.
8. **Private Wishlist Isolation**: `/users/{userId}/wishlist/{productId}` is strictly readable, listable, creatable, and deletable only by `isOwner(userId)` (or `isAdmin()`), with `savedAt == request.time` and immutable updates disabled.
9. **Restock Waitlist PII Protection**: `/waitlist/{entryId}` stores customer emails and restricts `get`/`list`/`delete` strictly to the owning `userId == request.auth.uid` or `isAdmin()`, requiring verified auth, deterministic ID `{productId}__{uid}`, valid email format, and `createdAt == request.time` on create, with updates disabled.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)

1. **Unauthenticated Review Write**: Anonymous caller attempts `create /reviews/prod_1__anon`.
2. **Unverified Email Review Write**: Caller with `email_verified: false` attempts `create /reviews/prod_1__u1`.
3. **Identity Spoofing**: User `u1` creates `/reviews/prod_1__u2` with `userId: "u2"`.
4. **Verified Purchase Spoofing**: User `u1` creates a review with `verifiedPurchase: true` without an existing `/users/u1/purchases/{productId}` doc.
5. **Out-of-Range Star Rating**: User `u1` submits `rating: 6` or `rating: 0` or `rating: 4.5` (float).
6. **Shadow Field Injection**: User `u1` adds `"isFeatured": true` to `/reviews/{id}` on create or update.
7. **Self-Role Escalation**: User `u1` creates or updates `/users/u1` with `role: "admin"`.
8. **Cross-User PII & Wishlist Read**: User `u2` attempts `get /users/u1/private/info` or `list /users/u1/wishlist`.
9. **Blanket User Listing**: User `u1` attempts `list /users` or `list /waitlist` without a `userId == request.auth.uid` filter.
10. **ID Poisoning**: Caller attempts `create /reviews/${"a".repeat(200)}` or invalid characters `../admin`.
11. **Backdated Timestamp Injection**: User `u1` passes a past timestamp instead of `request.time` for `createdAt` or `savedAt`.
12. **Immutable Field Mutation**: User `u1` updates an existing review trying to change `productId` or `createdAt`, or attempts `update` on `/users/u1/wishlist/{productId}` or `/waitlist/{entryId}`.
13. **Cross-User Waitlist Email Scraping**: User `u2` attempts `get /waitlist/prod_1__u1` or `create /waitlist/prod_1__u2` with `userId: "u1"`.
14. **Invalid Email / Shadow Field on Waitlist**: User `u1` attempts `create /waitlist/prod_1__u1` with invalid email `"not-an-email"` or extra key `"notified": true`.
