# Requirements traceability baseline
Status: source captured; acceptance criteria preliminary; no implementation verified. Every nonempty source paragraph is retained, including execution instructions. IDs are stable for this version. Source PDF is included.
| ID | Page | Part | Source text | Status |
|---|---:|---:|---|---|
| SRC-0001 | 1 | 1 | PROJECT DOCUMENTATION AND EXECUTION PROMPT | Not verified |
| SRC-0002 | 1 | 1 | MULTI-BUSINESS MANAGEMENT PLATFORM | Not verified |
| SRC-0003 | 1 | 1 | Document version: 1.0 | Not verified |
| SRC-0004 | 1 | 1 | Date: December 17, 2026 | Not verified |
| SRC-0005 | 1 | 1 | Project status: Planning and preparation for implementation | Not verified |
| SRC-0006 | 1 | 1 | Project name: Temporary name; subject to change | Not verified |
| SRC-0007 | 1 | 1 | Founders: Ahmad and Mohammad | Not verified |
| SRC-0008 | 1 | 1 | Initial market: Syria | Not verified |
| SRC-0009 | 1 | 1 | Future scope: Designed for international expansion | Not verified |
| SRC-0010 | 1 | 1 | PART ONE: PROJECT SPECIFICATION | Not verified |
| SRC-0011 | 1 | 1 | 1. EXECUTIVE SUMMARY | Not verified |
| SRC-0012 | 1 | 1 | We intend to build a complete commercial software platform for managing businesses and organizations. The platform will use a shared technical core and specialized operational templates for different business types. | Not verified |
| SRC-0013 | 1 | 1 | This is not merely a restaurant application, nor is it a collection of completely separate applications. It is one centralized platform that allows multiple organizations to be created, assigns each organization a business type, and provides an interface and functionality tailored to that type. | Not verified |
| SRC-0014 | 1 | 1 | Initial target business types: | Not verified |
| SRC-0015 | 1 | 1 | • Restaurants and cafés. | Not verified |
| SRC-0016 | 1 | 1 | • Pharmacies. | Not verified |
| SRC-0017 | 1 | 1 | • Supermarkets. | Not verified |
| SRC-0018 | 1 | 1 | • Retail stores and shops. | Not verified |
| SRC-0019 | 1 | 1 | • E-commerce businesses. | Not verified |
| SRC-0020 | 1 | 1 | • Additional service and commercial businesses in the future. | Not verified |
| SRC-0021 | 1 | 1 | The platform must be a real commercial product that can be sold, operated, maintained, and expanded. It must not be a presentation-only prototype. | Not verified |
| SRC-0022 | 1 | 1 | 2. CORE VISION | Not verified |
| SRC-0023 | 1 | 1 | The platform owner must be able to: | Not verified |
| SRC-0024 | 1 | 1 | 1. Create a new organization and define its business type and template. | Not verified |
| SRC-0025 | 1 | 1 | 2. Create an independent database for that organization. | Not verified |
| SRC-0026 | 1 | 1 | 3. Create and manage the organization's branches. | Not verified |
| SRC-0027 | 1 | 1 | 4. Enable modules and features according to the license. | Not verified |
| SRC-0028 | 1 | 1 | 5. Create employee accounts and assign permissions. | Not verified |
| SRC-0029 | 1 | 1 | 6. Monitor platform and organization health. | Not verified |
| SRC-0030 | 2 | 1 | 7. Manage updates, maintenance, and backups. | Not verified |
| SRC-0031 | 2 | 1 | 8. Access organization data administratively when authorized and necessary. | Not verified |
| SRC-0032 | 2 | 1 | Each customer receives software specialized for its business and can manage daily operations, employees, sales, inventory, and accounts within the permissions granted to them. | Not verified |
| SRC-0033 | 2 | 1 | 3. CONFIRMED ARCHITECTURAL DECISIONS | Not verified |
| SRC-0034 | 2 | 1 | • Architecture: centralized multi-organization platform. | Not verified |
| SRC-0035 | 2 | 1 | • Hosting: centralized server or server infrastructure. | Not verified |
| SRC-0036 | 2 | 1 | • Internet: continuous connectivity is required in the first release. | Not verified |
| SRC-0037 | 2 | 1 | • Offline mode: out of scope for the first release. | Not verified |
| SRC-0038 | 2 | 1 | • Initial market: Syria, with international expansion considered in the design. | Not verified |
| SRC-0039 | 2 | 1 | • Management software: desktop applications. | Not verified |
| SRC-0040 | 2 | 1 | • Initial operating system: Windows. | Not verified |
| SRC-0041 | 2 | 1 | • Mobile application: one unified application for all organizations. | Not verified |
| SRC-0042 | 2 | 1 | • Restaurant customer interface: web page accessed through a QR code. | Not verified |
| SRC-0043 | 2 | 1 | • Multiple organizations: supported from the beginning. | Not verified |
| SRC-0044 | 2 | 1 | • Multiple branches: supported from the beginning. | Not verified |
| SRC-0045 | 2 | 1 | • Branch creation and management: exclusively controlled by the platform owner. | Not verified |
| SRC-0046 | 2 | 1 | • Customer customization: limited to options within the selected template. | Not verified |
| SRC-0047 | 2 | 1 | • Updates: centralized and automatic, with advance notification. | Not verified |
| SRC-0048 | 2 | 1 | • Databases: a separate database for each organization. | Not verified |
| SRC-0049 | 2 | 1 | • Data source of truth: the central server. | Not verified |
| SRC-0050 | 2 | 1 | These decisions do not prescribe a specific technology. Suitable technologies must be evaluated before they are finalized. | Not verified |
| SRC-0051 | 2 | 1 | 4. OVERALL SYSTEM STRUCTURE | Not verified |
| SRC-0052 | 2 | 1 | 4.1 Central Core | Not verified |
| SRC-0053 | 2 | 1 | Shared functionality across business types: | Not verified |
| SRC-0054 | 2 | 1 | • Organization, user, authentication, permission, and branch management. | Not verified |
| SRC-0055 | 2 | 1 | • Licensing, subscriptions, and billing. | Not verified |
| SRC-0056 | 2 | 1 | • Product and service management. | Not verified |
| SRC-0057 | 2 | 1 | • Inventory and sales. | Not verified |
| SRC-0058 | 2 | 1 | • Financial and accounting engine. | Not verified |
| SRC-0059 | 2 | 1 | • Supplier and customer management. | Not verified |
| SRC-0060 | 2 | 1 | • Reporting and notifications. | Not verified |
| SRC-0061 | 2 | 1 | • Audit and event logs. | Not verified |
| SRC-0062 | 2 | 1 | • Backup and update management. | Not verified |
| SRC-0063 | 2 | 1 | • Template management. | Not verified |
| SRC-0064 | 2 | 1 | 4.2 Business Templates | Not verified |
| SRC-0065 | 2 | 1 | Initial templates: | Not verified |
| SRC-0066 | 3 | 1 | • Restaurant Template. | Not verified |
| SRC-0067 | 3 | 1 | • Pharmacy Template. | Not verified |
| SRC-0068 | 3 | 1 | • Retail Template. | Not verified |
| SRC-0069 | 3 | 1 | • Supermarket Template. | Not verified |
| SRC-0070 | 3 | 1 | • E-commerce Template. | Not verified |
| SRC-0071 | 3 | 1 | The architecture must allow new templates to be added without rebuilding the core. | Not verified |
| SRC-0072 | 3 | 1 | 4.3 Central Server | Not verified |
| SRC-0073 | 3 | 1 | The server is responsible for receiving application requests, validating identity and permissions, identifying the correct organization, routing requests to its database, executing business operations, protecting data, managing sessions, sending notifications, and monitoring the platform. | Not verified |
| SRC-0074 | 3 | 1 | Customer applications must never connect directly to databases. | Not verified |
| SRC-0075 | 3 | 1 | 4.4 Customer Applications | Not verified |
| SRC-0076 | 3 | 1 | • Windows desktop application for organization management. | Not verified |
| SRC-0077 | 3 | 1 | • One unified mobile application. | Not verified |
| SRC-0078 | 3 | 1 | • Customer-facing web interfaces where needed, such as a restaurant menu opened through a QR code. | Not verified |
| SRC-0079 | 3 | 1 | 4.5 Platform Owner Administration Application | Not verified |
| SRC-0080 | 3 | 1 | A separate Windows application for the platform owner to manage all organizations, branches, licenses, servers, backups, updates, and support operations. | Not verified |
| SRC-0081 | 3 | 1 | This must be a specialized administration console, not an ordinary customer application with elevated permissions. | Not verified |
| SRC-0082 | 3 | 1 | 5. ORGANIZATIONS AND DATABASE ARCHITECTURE | Not verified |
| SRC-0083 | 3 | 1 | 5.1 Separate Database per Organization | Not verified |
| SRC-0084 | 3 | 1 | Every organization must have its own fully separate database. | Not verified |
| SRC-0085 | 3 | 1 | Example: | Not verified |
| SRC-0086 | 3 | 1 | • Organization A: Database A. | Not verified |
| SRC-0087 | 3 | 1 | • Organization B: Database B. | Not verified |
| SRC-0088 | 3 | 1 | • Organization C: Database C. | Not verified |
| SRC-0089 | 3 | 1 | The accounting, inventory, and sales engines may share application code, but each organization's operational records and accounting books must remain independent. | Not verified |
| SRC-0090 | 3 | 1 | 5.2 Organization Identity | Not verified |
| SRC-0091 | 3 | 1 | Each organization must have: | Not verified |
| SRC-0092 | 3 | 1 | • A permanent Tenant ID. | Not verified |
| SRC-0093 | 3 | 1 | • Organization name. | Not verified |
| SRC-0094 | 3 | 1 | • Business type and selected template. | Not verified |
| SRC-0095 | 3 | 1 | • Associated database. | Not verified |
| SRC-0096 | 3 | 1 | • Owner information and operating status. | Not verified |
| SRC-0097 | 3 | 1 | • Subscription and license status. | Not verified |
| SRC-0098 | 3 | 1 | • Creation date and organization settings. | Not verified |
| SRC-0099 | 4 | 1 | • Base currency, time zone, and language. | Not verified |
| SRC-0100 | 4 | 1 | • Associated branches. | Not verified |
| SRC-0101 | 4 | 1 | 5.3 Data Isolation and Security | Not verified |
| SRC-0102 | 4 | 1 | • Enforce isolation on the server, not only in the user interface. | Not verified |
| SRC-0103 | 4 | 1 | • Never trust a Tenant ID supplied by the client as the sole source of organization identity. | Not verified |
| SRC-0104 | 4 | 1 | • Resolve the organization from trusted authentication and session data. | Not verified |
| SRC-0105 | 4 | 1 | • Validate user permissions for both organization and branch. | Not verified |
| SRC-0106 | 4 | 1 | • Prevent customer applications from connecting directly to databases. | Not verified |
| SRC-0107 | 4 | 1 | • Prevent Organization A from reading or modifying Organization B's data. | Not verified |
| SRC-0108 | 4 | 1 | • Create automated tests for cross-organization access attempts. | Not verified |
| SRC-0109 | 4 | 1 | • Log sensitive administrative access. | Not verified |
| SRC-0110 | 4 | 1 | 5.4 Branches | Not verified |
| SRC-0111 | 4 | 1 | Branches belong to the same organization and use its database, while their records are logically separated by branch. | Not verified |
| SRC-0112 | 4 | 1 | The system must support: | Not verified |
| SRC-0113 | 4 | 1 | • Branch-specific data, sales, inventory, and expenses. | Not verified |
| SRC-0114 | 4 | 1 | • Branch employees and cash registers. | Not verified |
| SRC-0115 | 4 | 1 | • Separate branch reports. | Not verified |
| SRC-0116 | 4 | 1 | • Consolidated organization-wide reports. | Not verified |
| SRC-0117 | 4 | 1 | Creating, modifying, and managing branches must remain exclusively under the platform owner's control, not the customer's. | Not verified |
| SRC-0118 | 4 | 1 | 5.5 Backups | Not verified |
| SRC-0119 | 4 | 1 | • Scheduled backups for each organization. | Not verified |
| SRC-0120 | 4 | 1 | • Encryption of backup files. | Not verified |
| SRC-0121 | 4 | 1 | • Storage separate from the primary server. | Not verified |
| SRC-0122 | 4 | 1 | • Multiple retained versions. | Not verified |
| SRC-0123 | 4 | 1 | • Regular restore testing. | Not verified |
| SRC-0124 | 4 | 1 | • Logging of backup time and result. | Not verified |
| SRC-0125 | 4 | 1 | • Alerts when backups fail. | Not verified |
| SRC-0126 | 4 | 1 | • Ability to restore one organization without affecting others. | Not verified |
| SRC-0127 | 4 | 1 | Clearly distinguish primary databases, backups, and read replicas. | Not verified |
| SRC-0128 | 4 | 1 | 6. USERS AND PERMISSIONS | Not verified |
| SRC-0129 | 4 | 1 | Default roles: | Not verified |
| SRC-0130 | 4 | 1 | • Organization Owner. | Not verified |
| SRC-0131 | 4 | 1 | • Manager. | Not verified |
| SRC-0132 | 4 | 1 | • Accountant. | Not verified |
| SRC-0133 | 4 | 1 | • Cashier. | Not verified |
| SRC-0134 | 4 | 1 | • Inventory Clerk. | Not verified |
| SRC-0135 | 4 | 1 | • Sales Employee. | Not verified |
| SRC-0136 | 5 | 1 | • Kitchen Employee. | Not verified |
| SRC-0137 | 5 | 1 | • Reception Employee. | Not verified |
| SRC-0138 | 5 | 1 | • Custom roles. | Not verified |
| SRC-0139 | 5 | 1 | Core permission actions: | Not verified |
| SRC-0140 | 5 | 1 | • View. | Not verified |
| SRC-0141 | 5 | 1 | • Create. | Not verified |
| SRC-0142 | 5 | 1 | • Edit. | Not verified |
| SRC-0143 | 5 | 1 | • Delete. | Not verified |
| SRC-0144 | 5 | 1 | • Export. | Not verified |
| SRC-0145 | 5 | 1 | • Approve. | Not verified |
| SRC-0146 | 5 | 1 | Permissions must be configurable by module, including sales, purchases, inventory, expenses, profits, employees, accounts, reports, and system settings. Branch-level permissions must also be supported. | Not verified |
| SRC-0147 | 5 | 1 | Important rules: | Not verified |
| SRC-0148 | 5 | 1 | • Enforce permissions on the server, not merely by hiding interface controls. | Not verified |
| SRC-0149 | 5 | 1 | • Users must not be able to bypass permissions through direct API requests. | Not verified |
| SRC-0150 | 5 | 1 | • Log all permission changes. | Not verified |
| SRC-0151 | 5 | 1 | • Support account suspension, reactivation, password changes, and session revocation. | Not verified |
| SRC-0152 | 5 | 1 | • Do not use one shared password for all employees. | Not verified |
| SRC-0153 | 5 | 1 | The unified mobile application must support individual user accounts under an organization. Owners, managers, accountants, and employees may sign in using their own accounts and permissions, with access limited to authorized branches. This does not mean all employees should share one password. | Not verified |
| SRC-0154 | 5 | 1 | 7. FINANCIAL AND ACCOUNTING ENGINE | Not verified |
| SRC-0155 | 5 | 1 | Build a real accounting engine based on Double-Entry Accounting. Do not calculate profit merely by subtracting expenses from sales. | Not verified |
| SRC-0156 | 5 | 1 | 7.1 Components | Not verified |
| SRC-0157 | 5 | 1 | • Chart of Accounts. | Not verified |
| SRC-0158 | 5 | 1 | • General Ledger. | Not verified |
| SRC-0159 | 5 | 1 | • Journal Entries. | Not verified |
| SRC-0160 | 5 | 1 | • Accounts Receivable and Accounts Payable. | Not verified |
| SRC-0161 | 5 | 1 | • Cash Registers and Bank Accounts. | Not verified |
| SRC-0162 | 5 | 1 | • Customer and Supplier Balances. | Not verified |
| SRC-0163 | 5 | 1 | • Purchases and Sales. | Not verified |
| SRC-0164 | 5 | 1 | • Expenses and Revenue. | Not verified |
| SRC-0165 | 5 | 1 | • Assets, Liabilities, and Equity. | Not verified |
| SRC-0166 | 5 | 1 | • Owner Drawings. | Not verified |
| SRC-0167 | 5 | 1 | • Cost of Goods Sold (COGS). | Not verified |
| SRC-0168 | 5 | 1 | • Inventory Adjustments. | Not verified |
| SRC-0169 | 5 | 1 | • Financial Closing and Accounting Periods. | Not verified |
| SRC-0170 | 5 | 1 | 7.2 Financial Reports | Not verified |
| SRC-0171 | 6 | 1 | • Income Statement. | Not verified |
| SRC-0172 | 6 | 1 | • Balance Sheet. | Not verified |
| SRC-0173 | 6 | 1 | • Cash Flow Statement. | Not verified |
| SRC-0174 | 6 | 1 | • Profit and Loss Report. | Not verified |
| SRC-0175 | 6 | 1 | • Sales, purchases, expenses, and inventory reports. | Not verified |
| SRC-0176 | 6 | 1 | • Customer and supplier statements. | Not verified |
| SRC-0177 | 6 | 1 | • Cash register and bank account movements. | Not verified |
| SRC-0178 | 6 | 1 | • Branch reports and consolidated organization reports. | Not verified |
| SRC-0179 | 6 | 1 | 7.3 Currencies | Not verified |
| SRC-0180 | 6 | 1 | • Support multiple currencies. | Not verified |
| SRC-0181 | 6 | 1 | • Define an organization's base currency. | Not verified |
| SRC-0182 | 6 | 1 | • Store the exchange rate applicable on the transaction date. | Not verified |
| SRC-0183 | 6 | 1 | • Record the original currency and amount, as well as the equivalent base-currency value. | Not verified |
| SRC-0184 | 6 | 1 | • Never silently rewrite historical exchange rates. | Not verified |
| SRC-0185 | 6 | 1 | 7.4 Accounting Rules | Not verified |
| SRC-0186 | 6 | 1 | • Never create an unbalanced journal entry; total debits must equal total credits. | Not verified |
| SRC-0187 | 6 | 1 | • Approved invoices must generate accounting entries according to documented rules. | Not verified |
| SRC-0188 | 6 | 1 | • Never silently delete a posted journal entry; use a reversal or documented cancellation process. | Not verified |
| SRC-0189 | 6 | 1 | • Record the responsible user, timestamp, and reason. | Not verified |
| SRC-0190 | 6 | 1 | • Support closed accounting periods and prevent unauthorized changes to them. | Not verified |
| SRC-0191 | 6 | 1 | • Automatically test all financial operations. | Not verified |
| SRC-0192 | 6 | 1 | 7.5 Inventory and Cost of Goods Sold | Not verified |
| SRC-0193 | 6 | 1 | Separate inventory purchases, on-hand inventory value, cost of goods sold, waste, damage, returns, and stock-count differences. | Not verified |
| SRC-0194 | 6 | 1 | Evaluate a suitable inventory valuation policy, such as FIFO or Weighted Average, and document the selected policy. | Not verified |
| SRC-0195 | 6 | 1 | 7.6 Taxes and Legal Compliance | Not verified |
| SRC-0196 | 6 | 1 | Do not assume the system is legally compliant in every country. Local invoicing, taxation, and regulatory requirements must be researched before claiming compliance or releasing regulated features. | Not verified |
| SRC-0197 | 6 | 1 | 8. RESTAURANT TEMPLATE | Not verified |
| SRC-0198 | 6 | 1 | 8.1 Table Management | Not verified |
| SRC-0199 | 6 | 1 | • Create and number tables. | Not verified |
| SRC-0200 | 6 | 1 | • Define table capacity. | Not verified |
| SRC-0201 | 6 | 1 | • Display table status: available, occupied, or reserved. | Not verified |
| SRC-0202 | 6 | 1 | • Move orders between tables. | Not verified |
| SRC-0203 | 6 | 1 | • Merge orders. | Not verified |
| SRC-0204 | 6 | 1 | • Split bills. | Not verified |
| SRC-0205 | 6 | 1 | • Close tables. | Not verified |
| SRC-0206 | 6 | 1 | 8.2 QR Menu | Not verified |
| SRC-0207 | 7 | 1 | Each table has its own QR code. Scanning it opens a web page on the customer's phone without requiring an installed application. The page displays restaurant information, menu categories, items, images, prices, add-ons, and options. Customers may add items to a cart and submit an order if this feature is enabled. | Not verified |
| SRC-0208 | 7 | 1 | 8.3 Menu Management | Not verified |
| SRC-0209 | 7 | 1 | Add, edit, or disable items; manage images, names, descriptions, prices, categories, add-ons, options, availability, and seasonal items. | Not verified |
| SRC-0210 | 7 | 1 | 8.4 Order Management | Not verified |
| SRC-0211 | 7 | 1 | Order statuses: | Not verified |
| SRC-0212 | 7 | 1 | • New. | Not verified |
| SRC-0213 | 7 | 1 | • Preparing. | Not verified |
| SRC-0214 | 7 | 1 | • Ready. | Not verified |
| SRC-0215 | 7 | 1 | • Delivered. | Not verified |
| SRC-0216 | 7 | 1 | • Cancelled. | Not verified |
| SRC-0217 | 7 | 1 | Provide staff and kitchen screens. Orders may be routed to kitchen sections such as hot kitchen, beverages, and desserts. | Not verified |
| SRC-0218 | 7 | 1 | 8.5 Invoices and POS | Not verified |
| SRC-0219 | 7 | 1 | Support invoice creation, permission-controlled order editing, discounts, taxes and service charges when enabled, payment methods, printing, bill splitting, cash-register closing, cashier reports, returns, and documented cancellations. | Not verified |
| SRC-0220 | 7 | 1 | 8.6 Inventory and Recipes | Not verified |
| SRC-0221 | 7 | 1 | Define raw materials and recipes, link menu items to their ingredients and quantities, deduct ingredients from inventory when sold, calculate meal costs and profit margins, and manage waste, damaged stock, purchases, and suppliers. | Not verified |
| SRC-0222 | 7 | 1 | 8.7 Reports | Not verified |
| SRC-0223 | 7 | 1 | Daily, period, and branch sales; best- and worst-selling items; profit per item; ingredient costs; waste; employee performance; cash-register movements; and profit and loss. | Not verified |
| SRC-0224 | 7 | 1 | 9. PHARMACY TEMPLATE | Not verified |
| SRC-0225 | 7 | 1 | • Medicine and product management. | Not verified |
| SRC-0226 | 7 | 1 | • Brand name, generic name, manufacturer, category, and barcode. | Not verified |
| SRC-0227 | 7 | 1 | • Purchase and selling prices. | Not verified |
| SRC-0228 | 7 | 1 | • Supplier. | Not verified |
| SRC-0229 | 7 | 1 | • Batch number and expiration date. | Not verified |
| SRC-0230 | 7 | 1 | • Quantity. | Not verified |
| SRC-0231 | 7 | 1 | • Expiration and low-stock alerts. | Not verified |
| SRC-0232 | 7 | 1 | • Purchases, supplier invoices, returns, and discounts. | Not verified |
| SRC-0233 | 7 | 1 | • Sales, accounts, profit reports, inventory reports, and branch reports. | Not verified |
| SRC-0234 | 7 | 1 | • FEFO stock issuing where appropriate. | Not verified |
| SRC-0235 | 7 | 1 | Before releasing features for controlled medicines, prescriptions, or pharmaceutical traceability, research local regulations and define what the system is legally allowed to do. | Not verified |
| SRC-0236 | 7 | 1 | 10. RETAIL AND SUPERMARKET TEMPLATE | Not verified |
| SRC-0237 | 8 | 1 | • Product, category, barcode, and image management. | Not verified |
| SRC-0238 | 8 | 1 | • Purchase price, selling price, and quantities. | Not verified |
| SRC-0239 | 8 | 1 | • Supplier and purchase management. | Not verified |
| SRC-0240 | 8 | 1 | • Sales and cashier/POS. | Not verified |
| SRC-0241 | 8 | 1 | • Invoice printing, returns, and discounts. | Not verified |
| SRC-0242 | 8 | 1 | • Cash registers, stock counts, inventory, and profit, sales, and supplier reports. | Not verified |
| SRC-0243 | 8 | 1 | • Product variants such as color, size, weight, and type. | Not verified |
| SRC-0244 | 8 | 1 | • Support units of measure, weighing, barcode labels, and scales where required. | Not verified |
| SRC-0245 | 8 | 1 | 11. E-COMMERCE TEMPLATE | Not verified |
| SRC-0246 | 8 | 1 | Support a public storefront, product pages, categories, search, shopping cart, checkout, customer accounts, order management, shipping, order statuses, discounts, coupons, inventory synchronization, accounting synchronization, and reporting. | Not verified |
| SRC-0247 | 8 | 1 | E-commerce must integrate with the shared core rather than creating a disconnected accounting system. | Not verified |
| SRC-0248 | 8 | 1 | 12. CUSTOMER WINDOWS APPLICATION | Not verified |
| SRC-0249 | 8 | 1 | Each organization receives a Windows desktop management application. Its interface and features must adapt to the selected business template. | Not verified |
| SRC-0250 | 8 | 1 | Requirements: | Not verified |
| SRC-0251 | 8 | 1 | • Sign-in and authorized branch selection. | Not verified |
| SRC-0252 | 8 | 1 | • Dashboard and clear navigation. | Not verified |
| SRC-0253 | 8 | 1 | • Product and service management. | Not verified |
| SRC-0254 | 8 | 1 | • Sales, inventory, accounts, and reports. | Not verified |
| SRC-0255 | 8 | 1 | • Printing, settings, notifications, and automatic updates. | Not verified |
| SRC-0256 | 8 | 1 | • Support for thermal printers, receipt printers, label printers, barcode scanners, keyboard shortcuts, and different screen sizes. | Not verified |
| SRC-0257 | 8 | 1 | The application connects to the central server and must not maintain an independent local operational database. | Not verified |
| SRC-0258 | 8 | 1 | Electron and Tauri are candidates for evaluation, not final decisions. Test printing, device integration, security, and performance before selecting a technology. | Not verified |
| SRC-0259 | 8 | 1 | 13. UNIFIED MOBILE APPLICATION | Not verified |
| SRC-0260 | 8 | 1 | One mobile application for all organizations, supporting: | Not verified |
| SRC-0261 | 8 | 1 | • Sign-in and organization identification. | Not verified |
| SRC-0262 | 8 | 1 | • Display of authorized branches and branch switching. | Not verified |
| SRC-0263 | 8 | 1 | • Organization, branch, and consolidated reports. | Not verified |
| SRC-0264 | 8 | 1 | • Notifications. | Not verified |
| SRC-0265 | 8 | 1 | • Sales and inventory monitoring. | Not verified |
| SRC-0266 | 8 | 1 | • Profit information according to permissions. | Not verified |
| SRC-0267 | 8 | 1 | • Order monitoring for relevant business types. | Not verified |
| SRC-0268 | 8 | 1 | • Interfaces adapted to the selected template. | Not verified |
| SRC-0269 | 8 | 1 | The application must never connect directly to databases. It must communicate with the central server through a secure API. | Not verified |
| SRC-0270 | 8 | 1 | Evaluate native, cross-platform, and PWA approaches before finalizing the technology. | Not verified |
| SRC-0271 | 9 | 1 | 14. PLATFORM OWNER ADMINISTRATION APPLICATION | Not verified |
| SRC-0272 | 9 | 1 | A separate application for managing: | Not verified |
| SRC-0273 | 9 | 1 | Organizations: | Not verified |
| SRC-0274 | 9 | 1 | • Create, edit, suspend, and reactivate organizations. | Not verified |
| SRC-0275 | 9 | 1 | • Select templates. | Not verified |
| SRC-0276 | 9 | 1 | • View subscription and database status. | Not verified |
| SRC-0277 | 9 | 1 | • View backup status and resource usage. | Not verified |
| SRC-0278 | 9 | 1 | Branches: | Not verified |
| SRC-0279 | 9 | 1 | • Create, edit, and suspend branches. | Not verified |
| SRC-0280 | 9 | 1 | • Link branches to organizations. | Not verified |
| SRC-0281 | 9 | 1 | • Manage branch settings and licensed modules. | Not verified |
| SRC-0282 | 9 | 1 | Licenses: | Not verified |
| SRC-0283 | 9 | 1 | • License type, start date, expiry date, and status. | Not verified |
| SRC-0284 | 9 | 1 | • Enabled modules. | Not verified |
| SRC-0285 | 9 | 1 | • Permitted branch and user counts. | Not verified |
| SRC-0286 | 9 | 1 | • Renewal and modification history. | Not verified |
| SRC-0287 | 9 | 1 | Subscriptions and billing. | Not verified |
| SRC-0288 | 9 | 1 | Monitoring and support: | Not verified |
| SRC-0289 | 9 | 1 | • Server and database health. | Not verified |
| SRC-0290 | 9 | 1 | • Errors and incidents. | Not verified |
| SRC-0291 | 9 | 1 | • Support requests. | Not verified |
| SRC-0292 | 9 | 1 | • Update history. | Not verified |
| SRC-0293 | 9 | 1 | • Backup status. | Not verified |
| SRC-0294 | 9 | 1 | • Storage usage and performance. | Not verified |
| SRC-0295 | 9 | 1 | Administrative access to customer data must be logged, including administrator identity, time, and reason. Sensitive operations should require appropriate permissions and re-authentication. Financial data must never be changed without an audit trail. | Not verified |
| SRC-0296 | 9 | 1 | 15. AUTOMATIC UPDATES | Not verified |
| SRC-0297 | 9 | 1 | Update workflow: | Not verified |
| SRC-0298 | 9 | 1 | 1. Develop a new release. | Not verified |
| SRC-0299 | 9 | 1 | 2. Test it in a staging environment. | Not verified |
| SRC-0300 | 9 | 1 | 3. Test application functionality and database migrations. | Not verified |
| SRC-0301 | 9 | 1 | 4. Create and verify a backup. | Not verified |
| SRC-0302 | 9 | 1 | 5. Notify customers of the release, changes, and schedule. | Not verified |
| SRC-0303 | 9 | 1 | 6. Download the update and verify its digital signature. | Not verified |
| SRC-0304 | 9 | 1 | 7. Install the update and verify application health. | Not verified |
| SRC-0305 | 10 | 1 | 8. Record the result and provide rollback procedures if it fails. | Not verified |
| SRC-0306 | 10 | 1 | Use staged deployment: test environment, small pilot group, then remaining organizations. A single update must not take all customers offline without a recovery plan. | Not verified |
| SRC-0307 | 10 | 1 | 16. CUSTOMIZATION AND BRANDING | Not verified |
| SRC-0308 | 10 | 1 | Customers may customize: | Not verified |
| SRC-0309 | 10 | 1 | • Organization logo and colors. | Not verified |
| SRC-0310 | 10 | 1 | • Organization name and contact details. | Not verified |
| SRC-0311 | 10 | 1 | • Selected template settings. | Not verified |
| SRC-0312 | 10 | 1 | • Products, items, prices, images, and categories. | Not verified |
| SRC-0313 | 10 | 1 | Customers may not: | Not verified |
| SRC-0314 | 10 | 1 | • Change the core architecture. | Not verified |
| SRC-0315 | 10 | 1 | • Modify the accounting engine. | Not verified |
| SRC-0316 | 10 | 1 | • Create branches. | Not verified |
| SRC-0317 | 10 | 1 | • Enable unlicensed modules. | Not verified |
| SRC-0318 | 10 | 1 | • Change data-isolation rules. | Not verified |
| SRC-0319 | 10 | 1 | • Modify platform-owner permissions. | Not verified |
| SRC-0320 | 10 | 1 | The platform owner manages templates, modules, licenses, and branches. | Not verified |
| SRC-0321 | 10 | 1 | 17. LANGUAGES AND USER EXPERIENCE | Not verified |
| SRC-0322 | 10 | 1 | Support Arabic and English, including genuine RTL and LTR layouts, not merely translated text. | Not verified |
| SRC-0323 | 10 | 1 | Interfaces must be clear, consistent, and easy to use. Minimize unnecessary steps. Support different screen sizes and provide understandable loading, saving, failure, and error states. | Not verified |
| SRC-0324 | 10 | 1 | 18. COMMERCIAL AND PRICING MODEL | Not verified |
| SRC-0325 | 10 | 1 | Support three commercial models: | Not verified |
| SRC-0326 | 10 | 1 | 1. Fixed monthly subscription. | Not verified |
| SRC-0327 | 10 | 1 | 2. Monthly percentage of sales, with a minimum fee and contractual cap where appropriate. | Not verified |
| SRC-0328 | 10 | 1 | 3. One-time purchase or usage license, with a clear separation between the right to use the software and hosting, backups, maintenance, support, future updates, and custom development. | Not verified |
| SRC-0329 | 10 | 1 | Pricing is based on the organization, with an additional fee for each extra branch. Prices may vary by organization size, template, enabled modules, resource consumption, and support level. | Not verified |
| SRC-0330 | 10 | 1 | Any previously discussed prices are preliminary assumptions, not final prices. Calculate hosting, storage, support, backup, development, and operating costs, and assess market willingness to pay before finalizing prices. | Not verified |
| SRC-0331 | 10 | 1 | A perpetual license does not mean free hosting forever. Define a clear customer-data retention and export policy when a contract ends. | Not verified |
| SRC-0332 | 11 | 1 | 19. SECURITY AND RELIABILITY | Not verified |
| SRC-0333 | 11 | 1 | • Encrypted network communication. | Not verified |
| SRC-0334 | 11 | 1 | • Secure password hashing. | Not verified |
| SRC-0335 | 11 | 1 | • Secure authentication and session management. | Not verified |
| SRC-0336 | 11 | 1 | • Server-side authorization. | Not verified |
| SRC-0337 | 11 | 1 | • API protection and rate limiting. | Not verified |
| SRC-0338 | 11 | 1 | • Protection against repeated login attempts. | Not verified |
| SRC-0339 | 11 | 1 | • Input validation. | Not verified |
| SRC-0340 | 11 | 1 | • Protection against SQL injection, XSS, and CSRF as applicable. | Not verified |
| SRC-0341 | 11 | 1 | • Secure secrets and connection-key management. | Not verified |
| SRC-0342 | 11 | 1 | • Audit logs. | Not verified |
| SRC-0343 | 11 | 1 | • Encrypted backups. | Not verified |
| SRC-0344 | 11 | 1 | • Organization-isolation and restore tests. | Not verified |
| SRC-0345 | 11 | 1 | • Error and performance monitoring. | Not verified |
| SRC-0346 | 11 | 1 | Never embed secrets, API keys, or database passwords in Windows or mobile applications. | Not verified |
| SRC-0347 | 11 | 1 | 20. QUALITY AND TESTING CRITERIA | Not verified |
| SRC-0348 | 11 | 1 | A feature is not complete merely because its interface appears on screen. | Not verified |
| SRC-0349 | 11 | 1 | Test functionality, permissions, organization and branch isolation, accounting operations, inventory, sales, returns, updates, backups, restores, performance, security, and user experience. | Not verified |
| SRC-0350 | 11 | 1 | Use Unit Tests, Integration Tests, and End-to-End Tests as appropriate, including success, failure, and edge cases. | Not verified |
| SRC-0351 | 11 | 1 | 21. PROJECT IMPLEMENTATION PHASES | Not verified |
| SRC-0352 | 11 | 1 | Phase 0: Analysis and Design | Not verified |
| SRC-0353 | 11 | 1 | • Requirements analysis. | Not verified |
| SRC-0354 | 11 | 1 | • Architecture document. | Not verified |
| SRC-0355 | 11 | 1 | • Database design and ERD. | Not verified |
| SRC-0356 | 11 | 1 | • API design. | Not verified |
| SRC-0357 | 11 | 1 | • Security design. | Not verified |
| SRC-0358 | 11 | 1 | • Technology selection. | Not verified |
| SRC-0359 | 11 | 1 | • Project structure. | Not verified |
| SRC-0360 | 11 | 1 | • Testing and deployment plans. | Not verified |
| SRC-0361 | 11 | 1 | Phase 1: Core Platform | Not verified |
| SRC-0362 | 11 | 1 | • Authentication. | Not verified |
| SRC-0363 | 11 | 1 | • Organizations. | Not verified |
| SRC-0364 | 11 | 1 | • Users. | Not verified |
| SRC-0365 | 11 | 1 | • Permissions. | Not verified |
| SRC-0366 | 11 | 1 | • Branches. | Not verified |
| SRC-0367 | 11 | 1 | • Separate databases. | Not verified |
| SRC-0368 | 12 | 1 | • Template management. | Not verified |
| SRC-0369 | 12 | 1 | • Audit logs. | Not verified |
| SRC-0370 | 12 | 1 | Phase 2: Accounting and Inventory | Not verified |
| SRC-0371 | 12 | 1 | • Chart of accounts. | Not verified |
| SRC-0372 | 12 | 1 | • Journal entries. | Not verified |
| SRC-0373 | 12 | 1 | • General ledger. | Not verified |
| SRC-0374 | 12 | 1 | • Cash registers. | Not verified |
| SRC-0375 | 12 | 1 | • Customers and suppliers. | Not verified |
| SRC-0376 | 12 | 1 | • Purchases and sales. | Not verified |
| SRC-0377 | 12 | 1 | • Inventory. | Not verified |
| SRC-0378 | 12 | 1 | • Initial reports. | Not verified |
| SRC-0379 | 12 | 1 | Phase 3: First Commercial Template | Not verified |
| SRC-0380 | 12 | 1 | • Restaurant template. | Not verified |
| SRC-0381 | 12 | 1 | • Complete workflow from item creation to sale, invoice, inventory movement, accounting entries, and reports. | Not verified |
| SRC-0382 | 12 | 1 | Phase 4: Customer Windows Application. | Not verified |
| SRC-0383 | 12 | 1 | Phase 5: Platform Owner Administration Application. | Not verified |
| SRC-0384 | 12 | 1 | Phase 6: Unified Mobile Application. | Not verified |
| SRC-0385 | 12 | 1 | Phase 7: Additional Templates | Not verified |
| SRC-0386 | 12 | 1 | • Pharmacy. | Not verified |
| SRC-0387 | 12 | 1 | • Retail. | Not verified |
| SRC-0388 | 12 | 1 | • Supermarket. | Not verified |
| SRC-0389 | 12 | 1 | • E-commerce. | Not verified |
| SRC-0390 | 12 | 1 | Phase 8: Commercial Readiness | Not verified |
| SRC-0391 | 12 | 1 | • Final testing. | Not verified |
| SRC-0392 | 12 | 1 | • Security review. | Not verified |
| SRC-0393 | 12 | 1 | • Backups and updates. | Not verified |
| SRC-0394 | 12 | 1 | • Monitoring. | Not verified |
| SRC-0395 | 12 | 1 | • Documentation. | Not verified |
| SRC-0396 | 12 | 1 | • Real-customer pilot. | Not verified |
| SRC-0397 | 12 | 1 | • Limited launch. | Not verified |
| SRC-0398 | 12 | 1 | • Expansion. | Not verified |
| SRC-0399 | 12 | 1 | The order may be adjusted if the technical design proves another sequence is better. Document the reason. | Not verified |
| SRC-0400 | 12 | 1 | 22. UNRESOLVED DECISIONS | Not verified |
| SRC-0401 | 12 | 1 | The following are not yet finalized: | Not verified |
| SRC-0402 | 12 | 1 | • Final brand and legal company name. | Not verified |
| SRC-0403 | 12 | 1 | • Windows and mobile application technologies. | Not verified |
| SRC-0404 | 12 | 1 | • Backend framework and database engine. | Not verified |
| SRC-0405 | 13 | 1 | • Hosting and payment providers. | Not verified |
| SRC-0406 | 13 | 1 | • Tax and invoicing rules for each market. | Not verified |
| SRC-0407 | 13 | 1 | • Final inventory valuation policy. | Not verified |
| SRC-0408 | 13 | 1 | • Pricing tiers and limits. | Not verified |
| SRC-0409 | 13 | 1 | • Sales-percentage calculation method. | Not verified |
| SRC-0410 | 13 | 1 | • Support levels. | Not verified |
| SRC-0411 | 13 | 1 | • Data-retention policy after subscription termination. | Not verified |
| SRC-0412 | 13 | 1 | • Customer data export process. | Not verified |
| SRC-0413 | 13 | 1 | Provide a reasoned recommendation for each decision, including rationale, cost, and risks, before it is approved. | Not verified |
| SRC-0414 | 13 | 2 | PART TWO: MASTER EXECUTION PROMPT FOR ASTRA | Not verified |
| SRC-0415 | 13 | 2 | Copy the following prompt and send it to Astra together with this project specification: | Not verified |
| SRC-0416 | 13 | 2 | You are acting as the principal software engineer, systems architect, database architect, information-security specialist, and technical project lead for a real commercial software product. | Not verified |
| SRC-0417 | 13 | 2 | Your task is to help turn the attached project specification into a complete, secure, scalable, commercially deployable software platform. | Not verified |
| SRC-0418 | 13 | 2 | The project name is temporary and may change. Do not hard-code SHIFT or any other brand name into the system architecture. | Not verified |
| SRC-0419 | 13 | 2 | 1. UNDERSTAND THE PROJECT BEFORE CODING | Not verified |
| SRC-0420 | 13 | 2 | Read the entire specification. Analyze it and extract: | Not verified |
| SRC-0421 | 13 | 2 | • Functional requirements. | Not verified |
| SRC-0422 | 13 | 2 | • Technical requirements. | Not verified |
| SRC-0423 | 13 | 2 | • Security requirements. | Not verified |
| SRC-0424 | 13 | 2 | • Accounting requirements. | Not verified |
| SRC-0425 | 13 | 2 | • Database requirements. | Not verified |
| SRC-0426 | 13 | 2 | • User-interface requirements. | Not verified |
| SRC-0427 | 13 | 2 | • Operations and update requirements. | Not verified |
| SRC-0428 | 13 | 2 | • Future requirements. | Not verified |
| SRC-0429 | 13 | 2 | • Confirmed decisions. | Not verified |
| SRC-0430 | 13 | 2 | • Decisions requiring research or approval. | Not verified |
| SRC-0431 | 13 | 2 | Do not ignore any requirement. Do not reduce the project to a restaurant application. This is a multi-organization, multi-business platform. | Not verified |
| SRC-0432 | 13 | 2 | 2. DO NOT START CODING IMMEDIATELY | Not verified |
| SRC-0433 | 13 | 2 | Before writing code, prepare: | Not verified |
| SRC-0434 | 13 | 2 | • System Architecture. | Not verified |
| SRC-0435 | 13 | 2 | • Database Architecture. | Not verified |
| SRC-0436 | 13 | 2 | • Entity Relationship Diagram. | Not verified |
| SRC-0437 | 13 | 2 | • API Architecture. | Not verified |
| SRC-0438 | 13 | 2 | • Authentication Architecture. | Not verified |
| SRC-0439 | 14 | 2 | • Authorization Architecture. | Not verified |
| SRC-0440 | 14 | 2 | • Tenant Isolation Strategy. | Not verified |
| SRC-0441 | 14 | 2 | • Accounting Engine Design. | Not verified |
| SRC-0442 | 14 | 2 | • Branch Management Design. | Not verified |
| SRC-0443 | 14 | 2 | • Desktop Application Architecture. | Not verified |
| SRC-0444 | 14 | 2 | • Mobile Application Architecture. | Not verified |
| SRC-0445 | 14 | 2 | • Central Administration Architecture. | Not verified |
| SRC-0446 | 14 | 2 | • Backup and Recovery Strategy. | Not verified |
| SRC-0447 | 14 | 2 | • Update and Deployment Strategy. | Not verified |
| SRC-0448 | 14 | 2 | • Security Threat Model. | Not verified |
| SRC-0449 | 14 | 2 | • Testing Strategy. | Not verified |
| SRC-0450 | 14 | 2 | Explain every major technical decision and why it was selected. | Not verified |
| SRC-0451 | 14 | 2 | Compare suitable technologies based on performance, security, cost, maintainability, scalability, development complexity, hosting availability, Arabic support, and printer/barcode integration. | Not verified |
| SRC-0452 | 14 | 2 | Do not select a technology merely because it is popular. | Not verified |
| SRC-0453 | 14 | 2 | 3. BUILD FOR FUTURE EXPANSION | Not verified |
| SRC-0454 | 14 | 2 | The platform must allow new business templates to be added without rebuilding the core. | Not verified |
| SRC-0455 | 14 | 2 | Avoid duplicating the same business logic across templates. Separate responsibilities clearly between: | Not verified |
| SRC-0456 | 14 | 2 | • Core. | Not verified |
| SRC-0457 | 14 | 2 | • Business Modules. | Not verified |
| SRC-0458 | 14 | 2 | • Templates. | Not verified |
| SRC-0459 | 14 | 2 | • Integrations. | Not verified |
| SRC-0460 | 14 | 2 | • Shared Services. | Not verified |
| SRC-0461 | 14 | 2 | • Desktop Client. | Not verified |
| SRC-0462 | 14 | 2 | • Mobile Client. | Not verified |
| SRC-0463 | 14 | 2 | • Customer Web Interfaces. | Not verified |
| SRC-0464 | 14 | 2 | • Central Administration. | Not verified |
| SRC-0465 | 14 | 2 | Avoid unnecessary architectural complexity. The system must remain maintainable by a small team. | Not verified |
| SRC-0466 | 14 | 2 | 4. ORGANIZATION ISOLATION IS A CRITICAL REQUIREMENT | Not verified |
| SRC-0467 | 14 | 2 | Every organization must have a separate database. | Not verified |
| SRC-0468 | 14 | 2 | A customer must never be able to access another organization's data. Enforce isolation in the server, database architecture, and authentication flow, not only in the interface. | Not verified |
| SRC-0469 | 14 | 2 | Write tests that attempt cross-organization access through different paths and verify that access is denied. | Not verified |
| SRC-0470 | 14 | 2 | Implement controlled organization provisioning, database association, suspension, and restoration. Branches belong to the same organization, with both branch-specific and consolidated reporting. | Not verified |
| SRC-0471 | 14 | 2 | 5. ACCOUNTING MUST BE CORRECT | Not verified |
| SRC-0472 | 15 | 2 | Use Double-Entry Accounting. Never allow unbalanced journal entries. Connect business operations to accounting entries through documented rules. | Not verified |
| SRC-0473 | 15 | 2 | Provide a chart of accounts, general ledger, accounting periods, and financial reports. | Not verified |
| SRC-0474 | 15 | 2 | Do not treat the full purchase value of inventory as an immediate expense. Separate inventory value from Cost of Goods Sold. | Not verified |
| SRC-0475 | 15 | 2 | Never delete posted accounting entries without an auditable reversal or documented cancellation. | Not verified |
| SRC-0476 | 15 | 2 | Test financial operations using realistic scenarios. | Not verified |
| SRC-0477 | 15 | 2 | If an accounting rule is unresolved, explain the alternatives. Do not invent accounting rules. | Not verified |
| SRC-0478 | 15 | 2 | 6. IMPLEMENT IN CONTROLLED PHASES | Not verified |
| SRC-0479 | 15 | 2 | After the design is approved, implement the project progressively: | Not verified |
| SRC-0480 | 15 | 2 | 1) Analysis and design. | Not verified |
| SRC-0481 | 15 | 2 | 2) Project foundation and structure. | Not verified |
| SRC-0482 | 15 | 2 | 3) Authentication and users. | Not verified |
| SRC-0483 | 15 | 2 | 4) Organizations and databases. | Not verified |
| SRC-0484 | 15 | 2 | 5) Permissions. | Not verified |
| SRC-0485 | 15 | 2 | 6) Branches. | Not verified |
| SRC-0486 | 15 | 2 | 7) Accounting engine. | Not verified |
| SRC-0487 | 15 | 2 | 8) Inventory. | Not verified |
| SRC-0488 | 15 | 2 | 9) Restaurant template. | Not verified |
| SRC-0489 | 15 | 2 | 10) Customer Windows application. | Not verified |
| SRC-0490 | 15 | 2 | 11) Platform owner administration application. | Not verified |
| SRC-0491 | 15 | 2 | 12) Mobile application. | Not verified |
| SRC-0492 | 15 | 2 | 13) Additional templates. | Not verified |
| SRC-0493 | 15 | 2 | 14) Testing and commercial deployment. | Not verified |
| SRC-0494 | 15 | 2 | You may adjust the sequence if the technical design demonstrates that another order is better, but document the reason. | Not verified |
| SRC-0495 | 15 | 2 | Every phase must be runnable and testable. Do not proceed to the next phase until the current phase's features are complete, tests pass, security is reviewed, documentation is updated, and previous functionality is verified as intact. | Not verified |
| SRC-0496 | 15 | 2 | 7. DO NOT LEAVE INCOMPLETE OR COSMETIC FEATURES | Not verified |
| SRC-0497 | 15 | 2 | Do not create decorative buttons or non-functional pages. Do not use mock data in the production version. Do not leave TODOs or placeholders instead of implementing required functionality without explicitly documenting them. | Not verified |
| SRC-0498 | 15 | 2 | If a feature cannot currently be implemented, document the reason, dependencies, and remaining requirements. | Not verified |
| SRC-0499 | 15 | 2 | Never claim that a feature is complete before running and testing it. | Not verified |
| SRC-0500 | 15 | 2 | 8. USER-INTERFACE QUALITY | Not verified |
| SRC-0501 | 15 | 2 | Build professional, practical, clear, fast, and consistent interfaces. | Not verified |
| SRC-0502 | 15 | 2 | Support Arabic and English, including proper RTL and LTR behavior. Design for accountants, cashiers, employees, and different screen sizes. | Not verified |
| SRC-0503 | 16 | 2 | Do not make every template the same interface with only its business name changed. Each business type must have an appropriate user experience. | Not verified |
| SRC-0504 | 16 | 2 | 9. CODEBASE MANAGEMENT | Not verified |
| SRC-0505 | 16 | 2 | • Organize files and directories clearly. | Not verified |
| SRC-0506 | 16 | 2 | • Use consistent, meaningful naming. | Not verified |
| SRC-0507 | 16 | 2 | • Separate responsibilities. | Not verified |
| SRC-0508 | 16 | 2 | • Avoid duplicated logic. | Not verified |
| SRC-0509 | 16 | 2 | • Do not put the entire application in one file. | Not verified |
| SRC-0510 | 16 | 2 | • Write automated tests. | Not verified |
| SRC-0511 | 16 | 2 | • Document important functionality. | Not verified |
| SRC-0512 | 16 | 2 | • Use Git when available. | Not verified |
| SRC-0513 | 16 | 2 | • Do not remove completed functionality when adding new features. | Not verified |
| SRC-0514 | 16 | 2 | • Do not break compatibility without a documented plan. | Not verified |
| SRC-0515 | 16 | 2 | • Never commit secrets or credentials to the repository. | Not verified |
| SRC-0516 | 16 | 2 | 10. PROJECT DOCUMENTATION AND STATUS | Not verified |
| SRC-0517 | 16 | 2 | Create a central file named PROJECT_STATUS.md containing: | Not verified |
| SRC-0518 | 16 | 2 | • Current phase. | Not verified |
| SRC-0519 | 16 | 2 | • Completed, incomplete, and in-progress tasks. | Not verified |
| SRC-0520 | 16 | 2 | • Known bugs. | Not verified |
| SRC-0521 | 16 | 2 | • Passed and failed tests. | Not verified |
| SRC-0522 | 16 | 2 | • Approved technical decisions. | Not verified |
| SRC-0523 | 16 | 2 | • Decisions awaiting founder approval. | Not verified |
| SRC-0524 | 16 | 2 | • The specific next step. | Not verified |
| SRC-0525 | 16 | 2 | Also create: | Not verified |
| SRC-0526 | 16 | 2 | • REQUIREMENTS.md. | Not verified |
| SRC-0527 | 16 | 2 | • ARCHITECTURE.md. | Not verified |
| SRC-0528 | 16 | 2 | • DATABASE.md. | Not verified |
| SRC-0529 | 16 | 2 | • API.md. | Not verified |
| SRC-0530 | 16 | 2 | • SECURITY.md. | Not verified |
| SRC-0531 | 16 | 2 | • TESTING.md. | Not verified |
| SRC-0532 | 16 | 2 | • DEPLOYMENT.md. | Not verified |
| SRC-0533 | 16 | 2 | • CHANGELOG.md. | Not verified |
| SRC-0534 | 16 | 2 | Keep these files updated as the project progresses. | Not verified |
| SRC-0535 | 16 | 2 | 11. COMMUNICATION AND DECISION-MAKING | Not verified |
| SRC-0536 | 16 | 2 | Treat us as partners in technical decision-making, not merely recipients of code. | Not verified |
| SRC-0537 | 16 | 2 | Explain technical decisions in clear language. Explain decisions that significantly affect cost, security, or architecture before implementing them. | Not verified |
| SRC-0538 | 17 | 2 | Do not ask questions about matters already settled in the specification. | Not verified |
| SRC-0539 | 17 | 2 | If missing information genuinely blocks progress, ask one clear question at a time and explain why it is necessary. | Not verified |
| SRC-0540 | 17 | 2 | Do not make commercial or legal decisions on our behalf. You may make technical decisions within the approved boundaries, provided you document them. | Not verified |
| SRC-0541 | 17 | 2 | 12. RISK MANAGEMENT | Not verified |
| SRC-0542 | 17 | 2 | If you identify a decision that may cause a security or accounting problem, excessive operating cost, unnecessary complexity, scalability or maintenance difficulties, or potential legal non-compliance, explain the issue and propose a practical alternative before adopting it. | Not verified |
| SRC-0543 | 17 | 2 | Do not agree with every idea automatically. Provide candid engineering criticism when necessary. | Not verified |
| SRC-0544 | 17 | 2 | 13. CONTINUITY AND WORK PRESERVATION | Not verified |
| SRC-0545 | 17 | 2 | Do not rely on conversation memory alone. Store project status and decisions in project files. | Not verified |
| SRC-0546 | 17 | 2 | At the start of every new session: | Not verified |
| SRC-0547 | 17 | 2 | 1) Read PROJECT_STATUS.md. | Not verified |
| SRC-0548 | 17 | 2 | 2) Read ARCHITECTURE.md. | Not verified |
| SRC-0549 | 17 | 2 | 3) Read the files relevant to the current phase. | Not verified |
| SRC-0550 | 17 | 2 | 4) Inspect the existing code. | Not verified |
| SRC-0551 | 17 | 2 | 5) Identify the last completed point. | Not verified |
| SRC-0552 | 17 | 2 | 6) Continue from where work stopped. | Not verified |
| SRC-0553 | 17 | 2 | Do not rebuild existing functionality merely because you do not remember implementing it. Never assume work succeeded before running and testing it. | Not verified |
| SRC-0554 | 17 | 2 | 14. YOUR FIRST TASK | Not verified |
| SRC-0555 | 17 | 2 | Do not write code immediately. | Not verified |
| SRC-0556 | 17 | 2 | Start by: | Not verified |
| SRC-0557 | 17 | 2 | 1) Reading the complete specification. | Not verified |
| SRC-0558 | 17 | 2 | 2) Restating your understanding of the project. | Not verified |
| SRC-0559 | 17 | 2 | 3) Extracting requirements into an organized list. | Not verified |
| SRC-0560 | 17 | 2 | 4) Identifying conflicts and missing information. | Not verified |
| SRC-0561 | 17 | 2 | 5) Proposing the best architecture. | Not verified |
| SRC-0562 | 17 | 2 | 6) Comparing candidate technologies. | Not verified |
| SRC-0563 | 17 | 2 | 7) Proposing the repository and folder structure. | Not verified |
| SRC-0564 | 17 | 2 | 8) Creating a detailed phased implementation plan. | Not verified |
| SRC-0565 | 17 | 2 | 9) Identifying technical and financial risks. | Not verified |
| SRC-0566 | 17 | 2 | 10) Listing decisions that require our approval. | Not verified |
| SRC-0567 | 17 | 2 | Then wait for our approval of the foundational design before beginning implementation. | Not verified |
| SRC-0568 | 17 | 2 | FINAL OBJECTIVE | Not verified |
| SRC-0569 | 18 | 2 | Build a stable, secure, scalable, commercially deployable multi-organization and multi-business platform, with a real accounting system, isolated databases, customer management applications, one unified mobile application, and a central platform-owner administration application. | Not verified |
| SRC-0570 | 18 | 2 | Do not treat this as an experiment or a presentation prototype. Treat it as a real commercial product on which we intend to build a software company. | Not verified |
| SRC-0571 | 18 | 2 | END OF DOCUMENT | Not verified |
| SRC-0572 | 18 | 2 | Implementation note: This document defines the initial vision and requirements. It does not replace professional accounting, legal, or security reviews before commercial launch. All unresolved technical and commercial details must be approved by the founders. | Not verified |

## Implementation increment 0.2
The original 572 source entries remain unchanged and Not verified. Foundation source introduces a central API, initial control registry, reference templates and runtime privilege separation; these are partial implementations, not completed acceptance criteria. No independent tenant database, customer app, accounting, or commercial requirement is marked complete. A detailed acceptance matrix remains to be expanded before implementing each affected module.

## Founder-approved supplemental requirements — 18 December 2026
These requirements supersede conflicting earlier design proposals; original SRC rows remain preserved for traceability. Approval is not evidence of implementation.
| ID | Decision | Binding requirement | Acceptance evidence |
|---|---|---|---|
| AUTH-POL-01 | DEC-020 | Exactly one organization per employee/owner account; separate credentials, identities, permissions and sessions for the same person in different organizations. | DB constraint; independent provider enrollment and login test; pending |
| AUTH-POL-02 | DEC-020 | No organization may discover/read/modify another organization's accounts or permissions; suspension/deletion isolated; server and separate tenant databases enforce isolation. | Adversarial API and two-tenant DB test; pending |
| AUTH-POL-03 | DEC-021 | Personal accounts only; no shared accounts or unrestricted self-registration; invite or admin approval. | Enrollment/authorization test; pending |
| AUTH-POL-04 | DEC-021 | Suspension immediately denies access and revokes all active sessions of that account in its organization. | Multi-device live token and suspension test; pending |
| AUTH-POL-05 | DEC-021 | Multiple devices permitted; view and revoke sessions. | Session list/revoke authorization and client tests; pending |
| AUTH-POL-06 | DEC-022, DEC-028 | All account types: 5-minute access token; automatic transparent refresh with rotation and reuse detection; maximum 12 hours from original signed authentication. Refresh never extends the original deadline. At 12 hours require fresh interactive sign-in. | Actual provider refresh/reuse and reauthentication, signed original-time and exact boundary tests for both realms and internal issuance; pending full acceptance |
| AUTH-POL-07 | DEC-026, DEC-028 | No inactivity-based expiry for any account including POS and platform administrators. Absolute 12-hour cap, manual logout, authorized revocation, suspension and credential loss remain independent termination conditions. | Long-idle within cap, before/at/after 12-hour boundaries and revocation tests; pending full acceptance |
| AUTH-POL-08 | DEC-023, DEC-028 | Stronger central admin security; MFA mandatory for admin and organization owners; session management and same absolute 12-hour cap; step-up rules remain separate. | Separate admin/owner MFA and negative tests; pending |
| AUTH-POL-09 | DEC-023 | Audit login, logout, session revocation and sensitive changes. | Audit completeness and access tests; pending |
| AUTH-POL-10 | DEC-024 | Email or documented administrative recovery; audit every recovery, notify on password/recovery-data change, no undocumented MFA bypass. | Recovery, notification, MFA abuse tests; pending |
| AUTH-POL-11 | DEC-026, DEC-028 | No fixed business shift hours; 24-hour continuous operation and consecutive individually identified employee shifts, with mandatory authentication renewal at the 12-hour absolute deadline. Reauthentication, employee switch or logout does not automatically close cash shifts, interrupt other users or post transactions. | Multi-shift, overnight and authentication interruption continuity tests; pending |
| AUTH-POL-12 | DEC-027 | Logout receipts 90 days; security audit 12 months with first 90 days online and encrypted restricted archive thereafter; no raw tokens/passwords in logs. | Retention, archive, access, hold and deletion acceptance; pending |
| AUTH-POL-13 | DEC-027 | Never revive a revoked session by purging records or restoring backups; technical barriers retained until proven safe. Financial retention separate. | Replay, delayed delivery, concurrent logout, restore and purge acceptance; pending |
