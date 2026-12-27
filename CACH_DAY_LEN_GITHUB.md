# Đẩy repo "LABE" lên GitHub (PhiThuongle)

Thư mục này đã là git repo, đã commit sẵn.

## Cách A — git thường
1. Tạo repo rỗng PUBLIC tên `LABE` tại https://github.com/new (KHÔNG tích Add README).
2. Trong thư mục này chạy:
```
git remote add origin https://github.com/PhiThuongle/LABE.git
git branch -M main
git push -u origin main
```
Đăng nhập bằng tài khoản PhiThuongle + Personal Access Token (https://github.com/settings/tokens, quyền "repo").

## Cách B — GitHub CLI
```
gh auth login
gh repo create LABE --public --source=. --remote=origin --push
```
