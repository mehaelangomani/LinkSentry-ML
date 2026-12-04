
# LinkSentry – Intelligent URL Threat Detection System

<p align="center">
  <strong>Identify Suspicious URLs. Stay Aware. Browse Safer.</strong>
</p>

<p align="center">
  An interactive URL threat detection application that uses a pretrained URL classification model to identify potentially phishing and legitimate URLs.
</p>

---

## 1. Project Description

LinkSentry is a URL threat detection application designed to help users identify potentially suspicious and phishing-related URLs.

Phishing attacks use deceptive links to imitate legitimate websites and trick users into revealing sensitive information, including passwords, banking details, and personal credentials.

LinkSentry provides an interactive interface where users can enter a URL and receive a classification result.

The application processes the submitted URL using a pretrained URLBERT-based classification model and displays whether the URL is predicted to be phishing or legitimate.

The project combines a custom web interface with Python-based application processing and machine learning inference.

**Live Application:**

https://linksentry-ml-hudhpa6ppkjdz8wkjge6vb.streamlit.app/

**GitHub Repository:**

https://github.com/mehaelangomani/LinkSentry-ML

---

## 2. Problem Statement

Phishing attacks are a growing cybersecurity concern. Attackers frequently create deceptive URLs that resemble legitimate websites to mislead users.

Many users find it difficult to identify suspicious links before clicking them.

Traditional URL checking methods may depend on predefined rules or previously reported malicious websites, which can limit their ability to recognize unfamiliar URLs.

LinkSentry addresses this problem by providing a simple URL classification interface that analyzes submitted URL text and displays a predicted security category.

---

## 3. Project Objectives

- Develop an interactive URL threat detection application.
- Provide a simple interface for submitting URLs.
- Identify potentially phishing and legitimate URLs.
- Integrate a pretrained URL classification model.
- Display classification results and confidence scores.
- Improve awareness of suspicious URL patterns.
- Provide an accessible application for basic URL analysis.
- Demonstrate the application of machine learning in cybersecurity.

---

## 4. Project Features

### 4.1 URL Scanning

- Accepts URLs entered by users.
- Provides an interactive URL input interface.
- Validates URL input before processing.
- Supports HTTP and HTTPS URL formats.

### 4.2 URL Classification

- Processes submitted URLs using the configured classification model.
- Predicts whether a URL is phishing or legitimate.
- Displays the predicted classification.

### 4.3 Confidence Score Display

- Displays the model's confidence score for its predicted class.
- Provides separate phishing and legitimate class scores.
- Presents classification results through the interface.

### 4.4 Interactive User Interface

- Custom-designed application interface.
- Clear navigation and scanning workflow.
- Structured result presentation.
- Input validation and error messages.

### 4.5 Model Processing

- Uses a pretrained URL classification model.
- Tokenizes URL text before inference.
- Processes model predictions using PyTorch.
- Converts model outputs into classification scores.

---

## 5. Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML5, CSS3, JavaScript |
| Application Framework | Streamlit |
| Programming Language | Python |
| Machine Learning Framework | PyTorch |
| NLP Library | Hugging Face Transformers |
| Model Repository | Hugging Face |
| Model Format | Safetensors |
| Version Control | Git and GitHub |
| Deployment | Streamlit Community Cloud |

---

## 6. Frontend Architecture and Technologies

LinkSentry uses a custom-designed frontend integrated into a Streamlit application.

### HTML5
- Defines the structure of the user interface.
- Organizes scanning elements and result sections.

### CSS3
- Controls application styling and layout.
- Provides visual presentation and responsive styling.

### JavaScript
- Handles frontend interactions.
- Captures submitted URL information.
- Sends scan requests to the Streamlit application through the custom component.

### Streamlit Custom Component

The frontend is embedded within the Streamlit application using a custom component.

The component allows communication between the browser-based interface and the Python application.

### Frontend Responsibilities

1. Display the URL scanning interface.
2. Accept user-submitted URLs.
3. Send scan requests to the application.
4. Receive classification results.
5. Display the predicted category and confidence score.

---

## 7. Backend Architecture and Technologies

LinkSentry does not use a separate FastAPI or Flask backend.

The Python application runs through Streamlit and handles the application's processing workflow.

### Main Application File: app.py

Responsibilities:

- Initializes the Streamlit application.
- Configures the application page.
- Embeds the custom frontend component.
- Receives URL scanning requests.
- Calls the URL prediction function.
- Maintains scan results using Streamlit session state.
- Updates the interface with classification results.

### Model Processing File: model.py

Responsibilities:

- Loads the pretrained model and tokenizer.
- Validates the model classification labels.
- Processes submitted URL strings.
- Performs model inference using PyTorch.
- Calculates classification scores.
- Returns prediction results.

### Application Workflow

1. The user enters a URL.
2. The frontend sends a scan request.
3. The Streamlit application receives the request.
4. The Python prediction function processes the URL.
5. The tokenizer converts the URL into model inputs.
6. The classification model generates prediction scores.
7. The application identifies the predicted category.
8. The result is returned to the frontend.

**Architecture Note:** The current application uses Streamlit for application processing. A separate REST API server has not been implemented.

---

## 8. Database Integration

### Current Implementation

LinkSentry does not currently integrate an online database.

The application processes submitted URLs and displays classification results without maintaining persistent user accounts or scan-history records.

| Database Requirement | Implementation Status |
|---|---|
| Supabase PostgreSQL | Not implemented |
| Database connection | Not implemented |
| Persistent scan history | Not implemented |
| User records | Not implemented |
| Database CRUD operations | Not implemented |
| Row Level Security | Not applicable |

### Possible Future Enhancements

- Integrate Supabase PostgreSQL.
- Store previous URL scan results.
- Maintain user-specific scanning history.
- Generate downloadable scan reports.
- Introduce persistent scan analytics.

These are proposed improvements, not existing features.

---

## 9. Authentication and Authorization

The current LinkSentry implementation does not include a user registration or login system.

Users can access the URL scanning interface without creating an account.

The application does not currently implement:

- User registration.
- User login.
- Password management.
- User session authentication.
- Role-based authorization.
- Protected user accounts.

These features may be considered for future development.

---

## 10. API Endpoints and Documentation

LinkSentry currently operates through a Streamlit custom component.

It does not expose a separately implemented REST API.

### Application Communication

The frontend communicates with the Python application through the Streamlit component interface.

The component sends scan requests containing:

- Action type.
- Submitted URL.
- Request identifier.

The Python application processes the request and passes the prediction result back to the component.

### Main Python Functions

| Function | Responsibility |
|---|---|
| `main()` | Runs the Streamlit application workflow. |
| `link_sentry_component()` | Embeds the custom frontend. |
| `predict_url(url)` | Processes and classifies submitted URLs. |
| `load_model_and_tokenizer()` | Loads and caches the pretrained model and tokenizer. |
| `get_model_info()` | Returns model configuration information. |

**API Documentation:** Not applicable because a separate REST API has not been implemented.

---

## 11. AI / Machine Learning Integration

LinkSentry uses a pretrained transformer-based URL classification model.

This is machine learning inference, not a generative AI chatbot or an external AI API integration.

### 11.1 Model Information

| Property | Details |
|---|---|
| Model Name | URLBERT-Tiny-v6 |
| Model Provider | Hugging Face |
| Model Repository | CrabInHoney/urlbert-tiny-v6 |
| Classification Head | ealvaradob_phishing_dataset |
| Model Revision | 020744435b3be870dabb2bba0b41237bea69b84b |
| Framework | PyTorch |
| Library | Hugging Face Transformers |
| Inference | Local Python execution |

**Model Repository:**

https://huggingface.co/CrabInHoney/urlbert-tiny-v6

### 11.2 Model Integration Architecture

1. The user submits a URL.
2. The Python application receives the URL.
3. The tokenizer converts the URL into numerical input tensors.
4. The pretrained transformer model processes the input.
5. The classification head produces output logits.
6. Softmax calculates the class scores.
7. The predicted class is selected.
8. The application returns the classification result.

### 11.3 Classification Categories

| Class | Meaning |
|---|---|
| 0 | Legitimate |
| 1 | Phishing |

The application verifies the configured model label mapping before performing predictions.

### 11.4 Example Input

```text
https://www.google.com
```

### 11.5 Example Output Structure

```json
{
  "label": "legitimate",
  "confidence": 97.88,
  "probabilities": {
    "phishing": 2.12,
    "legitimate": 97.88
  },
  "error": null
}
```

The values above illustrate the output format; actual predictions depend on the model.

### 11.6 AI / ML Documentation

- Hugging Face Model: https://huggingface.co/CrabInHoney/urlbert-tiny-v6
- Transformers Documentation: https://huggingface.co/docs/transformers
- PyTorch Documentation: https://pytorch.org/docs/stable/

---

## 12. Project Folder Structure

```text
LinkSentry-ML/
│
├── frontend_extracted/
│
├── link_sentry_component/
│   └── link_sentry_component/
│
├── model_evaluation/
│
├── app.py
│
├── model.py
│
├── test_model.py
│
├── requirements.txt
│
├── linksentry-frontend-pink-coral.zip
│
├── .gitignore
│
└── README.md
```

### Important Files

**app.py**

Main Streamlit application responsible for integrating the frontend and handling scanning requests.

**model.py**

Contains the pretrained model loading, URL processing, and prediction functionality.

**test_model.py**

Contains the model testing code.

**requirements.txt**

Contains the Python dependencies required to run the application.

**frontend_extracted/**

Contains the extracted frontend resources.

**link_sentry_component/**

Contains the Streamlit custom component used to embed the frontend.

**model_evaluation/**

Contains model evaluation resources.

---

## 13. Installation and Setup Instructions

### Prerequisites

- Python 3.10 or later.
- Git.
- Visual Studio Code or another code editor.
- Internet connection for downloading the pretrained model.

### Step 1: Clone the Repository

```bash
git clone https://github.com/mehaelangomani/LinkSentry-ML.git
```

### Step 2: Navigate to the Project

```bash
cd LinkSentry-ML
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Virtual Environment

Windows:

```powershell
venv\Scripts\activate
```

Linux / macOS:

```bash
source venv/bin/activate
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Run the Application

```bash
streamlit run app.py
```

### Step 7: Access the Application

Open the following URL:

```text
http://localhost:8501
```

The application will load in your browser.

The pretrained model files are downloaded from Hugging Face when required and cached for subsequent use.

---

## 14. Environment Variables Configuration

The current implementation does not require external API keys or database credentials.

| Configuration | Status |
|---|---|
| Google Gemini API Key | Not required |
| OpenAI API Key | Not required |
| Supabase URL | Not required |
| Supabase API Key | Not required |
| Database Password | Not required |
| External AI API Credentials | Not required |

The application requires an internet connection to retrieve the pretrained model if it is not already cached.

---

## 15. Application Screenshots

Screenshots of the actual application can be added to a `screenshots/` directory.

### 15.1 Landing Page

![LinkSentry Landing Page](screenshots/landing-page.png)

### 15.2 URL Scanning Interface

![URL Scanning Interface](screenshots/url-scanner.png)

### 15.3 Phishing Detection Result

![Phishing Detection Result](screenshots/phishing-result.png)

### 15.4 Legitimate URL Result

![Legitimate URL Result](screenshots/legitimate-result.png)

Replace these paths with actual screenshot files added to the repository.

---

## 16. Deployment Details

LinkSentry is deployed using Streamlit Community Cloud.

**Live Application:**

https://linksentry-ml-hudhpa6ppkjdz8wkjge6vb.streamlit.app/

**GitHub Repository:**

https://github.com/mehaelangomani/LinkSentry-ML

### Deployment Workflow

1. Project source code is maintained in GitHub.
2. Streamlit Community Cloud connects to the GitHub repository.
3. Dependencies are installed using requirements.txt.
4. The application loads the required pretrained model.
5. Streamlit launches the application.
6. Users access the scanning interface through the deployed URL.

---

## 17. Security Considerations and Limitations

LinkSentry analyzes URL text using a classification model.

It does not perform a complete website security inspection.

Current limitations include:

- It does not visit the submitted website.
- It does not inspect webpage HTML or JavaScript.
- It does not verify SSL certificates.
- It does not perform DNS analysis.
- It does not retrieve live domain reputation data.
- It may produce false-positive and false-negative predictions.
- Model confidence does not guarantee that a website is safe.

Users should treat the classification as an additional security indicator rather than definitive proof of website safety.

---

## 18. Future Enhancements

Potential future improvements include:

- Supabase PostgreSQL integration.
- User registration and login.
- Persistent URL scanning history.
- User-specific dashboards.
- Advanced URL feature analysis.
- Domain reputation checking.
- DNS and SSL certificate analysis.
- External threat intelligence integration.
- Downloadable scan reports.
- Improved mobile responsiveness.
- Expanded model evaluation.

These are planned enhancements and are not currently implemented.

---

## 19. References and Documentation

### Machine Learning

- Hugging Face Model Repository: https://huggingface.co/CrabInHoney/urlbert-tiny-v6
- Hugging Face Transformers: https://huggingface.co/docs/transformers
- PyTorch Documentation: https://pytorch.org/docs/stable/

### Application Development

- Python Documentation: https://docs.python.org/3/
- Streamlit Documentation: https://docs.streamlit.io/
- Streamlit Components: https://docs.streamlit.io/develop/concepts/custom-components

### Development and Deployment

- GitHub: https://github.com/mehaelangomani/LinkSentry-ML
- Streamlit Community Cloud: https://streamlit.io/cloud

---

## 20. Project Information

**Project Name:** LinkSentry

**Project Category:** Cybersecurity / URL Threat Detection

**Project Type:** Streamlit-Based Web Application

**Primary Technologies:** Python, Streamlit, HTML, CSS, JavaScript, PyTorch, Hugging Face Transformers.

**Developer:** Meha.E

**GitHub Repository:**

https://github.com/mehaelangomani/LinkSentry-ML

**Live Application:**

https://linksentry-ml-hudhpa6ppkjdz8wkjge6vb.streamlit.app/

---

<p align="center">
  <strong>LinkSentry – Making the Digital World Safer, One URL at a Time.</strong>
</p>
