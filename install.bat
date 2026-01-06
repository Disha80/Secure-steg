@echo off
echo Installing SecureSteg Pro Dependencies...
echo.

echo Installing required Python packages...
pip install streamlit>=1.28.0
pip install Pillow>=9.5.0
pip install plotly>=5.15.0
pip install pandas>=2.0.0
pip install numpy>=1.24.0
pip install qrcode>=7.4.2
pip install opencv-python>=4.8.0
pip install streamlit-option-menu>=0.3.6
pip install bcrypt>=4.0.1
pip install cryptography>=41.0.0

echo.
echo Installation complete!
echo.
echo To run the application:
echo streamlit run main.py
echo.
pause
