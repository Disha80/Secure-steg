# 🛡️ SecureSteg Pro - Advanced Image Steganography Suite

A comprehensive, professional-grade image steganography application built with Streamlit. This project goes beyond basic steganography to include user authentication, database integration, analytics, encryption, and much more.

## ✨ Key Features

### 🔐 **Security & Authentication**
- User registration and login system
- Password-based encryption for messages
- Secure session management
- BCrypt password hashing

### 🛡️ **Advanced Steganography**
- LSB (Least Significant Bit) steganography
- Real-time capacity calculation
- PSNR (Peak Signal-to-Noise Ratio) analysis
- Support for PNG, JPG, JPEG formats

### 📊 **Database & Analytics**
- SQLite database for operation history
- Comprehensive analytics dashboard
- User operation tracking
- Performance metrics and insights

### 🎨 **Modern UI/UX**
- Glassmorphism design with gradient backgrounds
- Responsive layout for all devices
- Interactive navigation menu
- Professional styling with custom CSS

### 📈 **Analytics & Reporting**
- Operation history tracking
- Visual charts and graphs (Plotly integration)
- Image quality analysis
- Usage statistics and trends

### 🔧 **Advanced Features**
- QR code generation for sharing
- Image capacity analysis
- Encryption status indicators
- Batch operation support
- Error handling and logging

## 🚀 Installation & Setup

### Method 1: Automatic Installation (Windows)
1. Download the project
2. Run `install.bat` as administrator
3. Run `streamlit run main.py`

### Method 2: Manual Installation
```bash
# Clone/download the project
cd image_steganography_project-main

# Install dependencies
pip install -r requirements.txt

# Run the application
streamlit run main.py
```

## 📋 Dependencies

```
streamlit>=1.28.0
Pillow>=9.5.0
sqlite3 (built-in)
plotly>=5.15.0
pandas>=2.0.0
numpy>=1.24.0
cryptography>=41.0.0
qrcode>=7.4.2
opencv-python>=4.8.0
streamlit-option-menu>=0.3.6
bcrypt>=4.0.1
```

## 🎯 Usage Guide

### 1. **Account Setup**
- Create a new account or login with existing credentials
- Secure password authentication with hashing

### 2. **Hide Messages**
- Upload a cover image (PNG, JPG, JPEG)
- Enter your secret message
- Optional: Enable encryption with password
- View real-time capacity usage
- Download the encoded image

### 3. **Reveal Messages**
- Upload an encoded image
- Optional: Enter decryption password if encrypted
- View extracted message with analysis
- See operation statistics

### 4. **Analytics Dashboard**
- View operation history
- Analyze usage patterns
- Monitor image quality metrics
- Track encryption usage

## 📁 Project Structure

```
image_steganography_project-main/
├── main.py                 # Main application file
├── requirements.txt        # Python dependencies
├── install.bat            # Windows installation script
├── README.md              # This file
└── steganography_history.db # SQLite database (created automatically)
```

## 🏗️ Technical Architecture

### **Database Schema**
- **Users Table**: User authentication and management
- **Operations Table**: Track all steganography operations
- **Image Analysis Table**: Store technical metrics and analysis

### **Security Features**
- Password hashing with BCrypt
- Session state management
- SQL injection prevention
- Secure file handling

### **Performance Optimizations**
- Efficient image processing
- Database indexing
- Lazy loading of components
- Optimized memory usage

## 📊 Features Comparison

| Feature | Basic Version | SecureSteg Pro |
|---------|--------------|----------------|
| Hide/Reveal Messages | ✅ | ✅ |
| User Authentication | ❌ | ✅ |
| Database Integration | ❌ | ✅ |
| Encryption Support | ❌ | ✅ |
| Analytics Dashboard | ❌ | ✅ |
| Operation History | ❌ | ✅ |
| Image Quality Analysis | ❌ | ✅ |
| QR Code Generation | ❌ | ✅ |
| Professional UI | ❌ | ✅ |
| Responsive Design | ❌ | ✅ |

## 🎓 Educational Value

This project demonstrates:
- **Database Design**: SQLite integration with proper schema
- **Security Practices**: Authentication, encryption, session management
- **UI/UX Design**: Modern web application interface
- **Data Visualization**: Charts and analytics with Plotly
- **Software Architecture**: Modular, scalable code structure
- **Error Handling**: Comprehensive exception management
- **Documentation**: Professional project documentation

## 🔬 Technical Highlights

### **Image Processing**
- Real-time PSNR calculation
- Capacity analysis and optimization
- Multi-format support
- Quality preservation techniques

### **Cryptography**
- Fernet symmetric encryption
- Password-based key derivation
- Secure random number generation
- Encryption status indicators

### **Database Operations**
- Prepared statements for security
- Transaction management
- Data integrity constraints
- Performance optimizations

## 🚧 Future Enhancements

- [ ] Multi-language support
- [ ] Cloud storage integration
- [ ] API endpoint development
- [ ] Mobile application version
- [ ] Advanced steganalysis detection
- [ ] Batch processing capabilities
- [ ] Video steganography support

## 📄 License

This project is for educational purposes only. Use responsibly and in accordance with local laws and regulations.

## 🤝 Contributing

This is a college project, but suggestions and improvements are welcome!

## 📞 Support

For issues or questions, please check the code comments or create an issue in the project repository.

---

**🛡️ SecureSteg Pro** - Where Security Meets Innovation
