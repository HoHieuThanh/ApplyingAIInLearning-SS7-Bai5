1. Mô tả ngắn gọn ý đồ thiết kế

Mục tiêu là xây dựng một quy trình Prompt Engineering giúp AI sinh ra mã nguồn bảo mật theo chuẩn doanh nghiệp thay vì chỉ tạo một hàm AES đơn giản.

Quy trình gồm 3 bước:

Bước 1: Mô tả rõ yêu cầu kỹ thuật
Java 17.
Sử dụng javax.crypto.
Tạo lớp SecurityDecryptor.
Cung cấp phương thức:
decrypt(String encryptedPassword,
        String secretKey)

Bước 2: Đưa vào các kịch bản What-if

Buộc AI phải xử lý:

encryptedPassword = null
encryptedPassword rỗng
secretKey = null
secretKey rỗng
secretKey sai
Chuỗi AES không hợp lệ

và ánh xạ thành:

DecryptionException

thay vì để chương trình sập.

Bước 3: Kiểm thử

Yêu cầu AI sinh:

JUnit 5 Test.
Kiểm thử thành công.
Kiểm thử lỗi.
Kiểm thử Edge Case.
Kiểm thử ngoại lệ.

Nhờ vậy mã nguồn có thể sử dụng thực tế trong hệ thống tài chính.

2. Prompt gửi AI

Bạn là Security Engineer chuyên phát triển hệ thống Java Enterprise.

Nhiệm vụ của bạn là xây dựng một module giải mã mật khẩu cơ sở dữ liệu cho ứng dụng tài chính.

Bối cảnh

Mật khẩu database được lưu dưới dạng AES encrypted string trong file cấu hình hoặc biến môi trường.

Hệ thống cần giải mã chuỗi này trước khi kết nối cơ sở dữ liệu.

Yêu cầu kỹ thuật
Ngôn ngữ
Java 17
Thư viện

Chỉ sử dụng thư viện bảo mật mặc định của Java:

javax.crypto
java.security

Không sử dụng thư viện bên thứ ba.

Lớp cần tạo
public class SecurityDecryptor
Phương thức
public String decrypt(
        String encryptedPassword,
        String secretKey)
Thuật toán
AES
SecretKeySpec
Base64 decoding
Kịch bản What-if

Phân tích và xử lý các tình huống sau:

Trường hợp 1

encryptedPassword = null

Trường hợp 2

encryptedPassword = ""

Trường hợp 3

secretKey = null

Trường hợp 4

secretKey = ""

Trường hợp 5

secretKey không đúng với khóa dùng để mã hóa

Trường hợp 6

encryptedPassword không phải chuỗi Base64 hợp lệ

Trường hợp 7

Dữ liệu AES bị chỉnh sửa hoặc hỏng

Ràng buộc bảo mật
Không được log mật khẩu gốc.
Không được log secretKey.
Chỉ ghi log thông tin tổng quát.
Bắt các ngoại lệ:
BadPaddingException
InvalidKeyException
IllegalArgumentException
GeneralSecurityException
Chuyển đổi tất cả thành ngoại lệ tùy chỉnh:
DecryptionException
Giữ nguyên stack trace bên trong cause.
Logging

Sử dụng:

@Slf4j

Ví dụ:

log.error("Failed to decrypt database password");

Không ghi:

encryptedPassword
secretKey
plaintext password
Đầu ra mong muốn
Giải thích thiết kế.
Mã nguồn lớp DecryptionException.
Mã nguồn lớp SecurityDecryptor hoàn chỉnh.
Bộ JUnit 5 test case đầy đủ.
Giải thích các test case Edge Case.

3. Mã nguồn Java do AI sinh ra
DecryptionException.java
public class DecryptionException extends Exception {

    public DecryptionException(
            String message
    ) {
        super(message);
    }

    public DecryptionException(
            String message,
            Throwable cause
    ) {
        super(message, cause);
    }
}
SecurityDecryptor.java
import lombok.extern.slf4j.Slf4j;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.util.Base64;

@Slf4j
public class SecurityDecryptor {

    private static final String AES = "AES";

    public String decrypt(
            String encryptedPassword,
            String secretKey
    ) throws DecryptionException {

        if (encryptedPassword == null
                || encryptedPassword.isBlank()) {

            throw new DecryptionException(
                    "Encrypted password is empty"
            );
        }

        if (secretKey == null
                || secretKey.isBlank()) {

            throw new DecryptionException(
                    "Secret key is empty"
            );
        }

        try {

            SecretKeySpec keySpec =
                    new SecretKeySpec(
                            secretKey.getBytes(
                                    StandardCharsets.UTF_8),
                            AES
                    );

            Cipher cipher =
                    Cipher.getInstance(AES);

            cipher.init(
                    Cipher.DECRYPT_MODE,
                    keySpec
            );

            byte[] decoded =
                    Base64.getDecoder()
                            .decode(encryptedPassword);

            byte[] decrypted =
                    cipher.doFinal(decoded);

            return new String(
                    decrypted,
                    StandardCharsets.UTF_8
            );

        } catch (BadPaddingException e) {

            log.error(
                    "Failed to decrypt database password"
            );

            throw new DecryptionException(
                    "Invalid decryption key or corrupted data",
                    e
            );

        } catch (InvalidKeyException e) {

            log.error(
                    "Invalid AES key"
            );

            throw new DecryptionException(
                    "Invalid secret key",
                    e
            );

        } catch (IllegalArgumentException e) {

            log.error(
                    "Invalid Base64 encrypted string"
            );

            throw new DecryptionException(
                    "Encrypted string format invalid",
                    e
            );

        } catch (GeneralSecurityException e) {

            log.error(
                    "Security exception during decryption"
            );

            throw new DecryptionException(
                    "Unable to decrypt password",
                    e
            );
        }
    }
}

4. Bộ JUnit 5 Test Case
SecurityDecryptorTest.java
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private final SecurityDecryptor decryptor =
            new SecurityDecryptor();

    @Test
    void shouldThrowWhenPasswordIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        null,
                        "1234567890123456"
                )
        );
    }

    @Test
    void shouldThrowWhenPasswordIsEmpty() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "",
                        "1234567890123456"
                )
        );
    }

    @Test
    void shouldThrowWhenKeyIsNull() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "abc",
                        null
                )
        );
    }

    @Test
    void shouldThrowWhenKeyIsEmpty() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "abc",
                        ""
                )
        );
    }

    @Test
    void shouldThrowForInvalidBase64() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "@@@INVALID@@@",
                        "1234567890123456"
                )
        );
    }

    @Test
    void shouldThrowForWrongKey() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "U2FtcGxlRW5jcnlwdGVkRGF0YQ==",
                        "wrongwrongwrong1"
                )
        );
    }

    @Test
    void shouldThrowForCorruptedCipherText() {

        assertThrows(
                DecryptionException.class,
                () -> decryptor.decrypt(
                        "VGhpcy1Jcy1Ob3QtQUVTLURhdGE=",
                        "1234567890123456"
                )
        );
    }
}